/*
l2_bin_dissector.c
Copyright (c) 2016, The Linux Foundation. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above
      copyright notice, this list of conditions and the following
      disclaimer in the documentation and/or other materials provided
      with the distribution.
    * Neither the name of The Linux Foundation nor the names of its
      contributors may be used to endorse or promote products derived
      from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED "AS IS" AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT
ARE DISCLAIMED.  IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS
BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <direct.h>
#include "gmodule.h"
#include <stdio.h>
#include <stdlib.h>
#include <glib.h>
#include <epan/packet.h>
#include <string.h>
#include <epan/tvbuff-int.h>
#include <stdint.h>

void read_asn1_type_table(void);

void dissect_l2(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree);
static dissector_handle_t l2Dissector_handle;
static int proto_l2Dissector =-1;

static int global_port_l2bin =65534;

#ifdef IS_LITTLE_ENDIAN
#undef IS_LITTLE_ENDIAN
#endif
#define IS_LITTLE_ENDIAN 1 //0
#if(IS_LITTLE_ENDIAN)
#define tvb_get_ntohs tvb_get_letohs
#define tvb_get_ntoh24 tvb_get_letoh24
#define tvb_get_ntohl tvb_get_letohl
#define tvb_get_ntoh64 tvb_get_letoh64
#endif

#define HF_FILL_COMMON_VALUES(hf,val)\
hf[val].hfinfo.strings = NULL;\
hf[val].hfinfo.bitmask = 0x0;\
hf[val].hfinfo.id = -1;\
hf[val].hfinfo.parent = 0;\
hf[val].hfinfo.ref_type = HF_REF_TYPE_NONE;\
hf[val].hfinfo.bitshift = 0;\
hf[val].hfinfo.same_name_next = NULL;\
hf[val].hfinfo.same_name_prev = NULL;

#define LOG_MAX_ID 2000
#define MAX_LOG_STR_VALUES 2
#define MAX_LOG_STR_LEN 14
#define MAX_LOG_INFO_STR_LEN 36
#define MAX_LOG_INT_VALUES 5
#define MAX_LOG_FLOAT_VALUES 2
#define MAX_LOG_LEVEL_STR_LEN 16
#define MAX_LOG_AREA_STR_LEN 16
#define MAX_LOG_DIS_STR_LEN 128
#define MAX_LOG_DEF_STR_VALUES MAX_LOG_INT_VALUES + \
                               MAX_LOG_FLOAT_VALUES + \
                               MAX_LOG_STR_VALUES

#define MAX_HF_NUM (LOG_MAX_ID * 9)

#define VARINIT int offset_counter = 0; proto_item *item = NULL; \
    proto_tree *subtree =  NULL; \
    proto_item *local_ptr_to_currently_added_item = NULL;

typedef struct LogParamValuesT {
    uint32_t  logId;
    uint32_t  timestampSec;
    uint32_t  timestampUsec;
    uint32_t  globalTick;
    uint32_t  intValues[MAX_LOG_INT_VALUES];
    char   strValues[MAX_LOG_STR_VALUES][MAX_LOG_STR_LEN];
} LogParamValues;

int ett_enb = -1;
int ett_enb_lte_header = -1;

int hf_enb_lte_header = -1;
int hf_enb_lte_header_globalticksfn = -1;
int hf_enb_lte_header_globalticksf = -1;
int hf_enb_lte_header_timestampUSec = -1;
int hf_enb_lte_header_timestampSec = -1;
int hf_enb_lte_header_log_id = -1;
int hf_enb_lte_l2_bin_intf = -1;

static gint *ett[] =
{
    &ett_enb,
    &ett_enb_lte_header,
};

struct tm *gmtime_r(const time_t *clock, struct tm *result)
{
    return 1;
}
enum ftenum ftnone = FT_NONE;
enum ftenum ftint32 = FT_INT32;
enum ftenum ftstr = FT_STRING;
enum ftenum ftint8 = FT_INT8;

enum field_display_e basenone = BASE_NONE;
enum field_display_e basehexdec = BASE_HEX_DEC;

static hf_register_info hf[MAX_HF_NUM]=
{
    { &hf_enb_lte_header, {"LTE Header IE", "enb.lte_header", FT_NONE, \
        BASE_NONE, NULL, 0x0, "LTE Header IE", HFILL}},
    { &hf_enb_lte_header_globalticksfn, {"Global Tick SFN", \
        "enb.lte_header.globalticksfn", FT_UINT16, BASE_HEX_DEC , NULL, \
        0x0, "Global Tick SFN", HFILL}},
    { &hf_enb_lte_header_globalticksf, {"Global Tick SF", \
        "enb.lte_header.globalticksf", FT_UINT16, \
        BASE_HEX_DEC, NULL, 0x0, "Global Tick SF", HFILL}},
    { &hf_enb_lte_header_timestampUSec, {"Time Stamp Micro Sec", \
        "enb.lte_header.timestampUSec", FT_UINT32, BASE_HEX_DEC, \
        NULL, 0x0, "Time Stamp Micro Sec", HFILL}},
    { &hf_enb_lte_header_timestampSec, {"Time Stamp Sec", \
        "enb.lte_header.timestampSec", FT_UINT32, BASE_HEX_DEC, NULL, \
        0x0, "Time Stamp Sec", HFILL}},
    { &hf_enb_lte_header_log_id, {"Log Id", "enb.lte_header.log_id", \
        FT_UINT32, BASE_HEX_DEC , NULL, 0x0, "Log Id", HFILL}},
    { &hf_enb_lte_l2_bin_intf, {"LTE_L2_BIN_INTF", "enb.lte_l2_bin_intf", \
        FT_NONE, BASE_NONE, NULL, 0x0, "LTE_L2_BIN_INTF", HFILL}},
};

int idx = 7;
int numhf = 7;
extern gboolean WsToXmlReader(const char* xmlPath);
extern gboolean WsToXmlGetDetails(uint32_t logId, char* log_str,
    int32_t len, uint16_t* hfidx, uint16_t* intfields, uint16_t* floatfields,
    uint16_t* strfields);

void populateHfParams(int idx, const char* name, int nameLen,
            const char* abbrev1, int abbrev1Len, const char* abbrev2,
            int abbrev2Len, enum ftenum type, int display);

void populateHfParams(int idx, const char* name, int nameLen,
            const char* abbrev1, int abbrev1Len, const char* abbrev2,
            int abbrev2Len, enum ftenum type, int display)
{
    if(NULL != name && NULL != abbrev1 && NULL != abbrev2)
    {
        strncpy((char *)(hf[idx].hfinfo.name), name, nameLen);
        strncpy((char *)(hf[idx].hfinfo.abbrev), abbrev1, abbrev1Len);
        strncat((char *)(hf[idx].hfinfo.abbrev), abbrev2, abbrev2Len);
        strncpy((char *)(hf[idx].hfinfo.blurb), name, nameLen);
    }
    hf[idx].hfinfo.type = type;
    hf[idx].hfinfo.display = (enum field_display_e) display;
    HF_FILL_COMMON_VALUES(hf,idx);
}


/****************************************************************************
 * Function Name  :proto_reg_handoff_l2Dissector
 * Inputs         :None
 * Outputs        :None
 * Returns        :None
 * Description    :This function creates the dissector and registers a routine
 *                 to be called to do the actual dissecting.
 ****************************************************************************/
void proto_reg_handoff_l2Dissector(void)
{
    static gboolean initialized=FALSE;
    if (!initialized)
    {
        l2Dissector_handle = create_dissector_handle(dissect_l2, \
            proto_l2Dissector);
        dissector_add("udp.port", global_port_l2bin, l2Dissector_handle);
    }
}



/*****************************************************************************
 * Function Name  :proto_register_l2Dissector
 * Inputs         :None
 * Outputs        :None
 * Returns        :None
 * Description    :This function registers the given protocol. The L2 Bin
 *                 Logarray structure values are mapped to hf_register_info hf
 *****************************************************************************/
void proto_register_l2Dissector (void)
{
    char* path;
    char* pch;
    if (proto_l2Dissector == -1)
    {
        int i, cnt = 0, b = 0, d = 0;
        char local_strValues[MAX_LOG_DEF_STR_VALUES][MAX_LOG_INFO_STR_LEN] \
            = {{0},{0}};
        for (i = 7; i < MAX_HF_NUM; i++)
        {
            hf[i].p_id              = (int *)malloc(8);
            memset((void *)hf[i].p_id,'\0',8);
            *(hf[i].p_id)           = -1;
            hf[i].hfinfo.name       = (char*) malloc (sizeof(char) \
                * MAX_LOG_DIS_STR_LEN);
            hf[i].hfinfo.abbrev     = (char*) malloc (sizeof(char) \
                * MAX_LOG_DIS_STR_LEN);
            hf[i].hfinfo.type       = FT_UINT32;
            hf[i].hfinfo.display    = BASE_HEX_DEC;
            hf[i].hfinfo.strings    = NULL;
            hf[i].hfinfo.bitmask    = 0x0;
            hf[i].hfinfo.blurb      = (char*) malloc (sizeof(char) \
                * MAX_LOG_DIS_STR_LEN);
            hf[i].hfinfo.id         = HFILL;
        }
        _get_pgmptr(&path);
        pch = strrchr ( path, '\\' );
        strcpy(pch+1, "plugins\\1.8.6\\");

        if (FALSE == WsToXmlReader(path))
            return;

        proto_l2Dissector = proto_register_protocol("lte_l2Dissector", \
            "LTE_L2_BIN", "l2_dissector");
        proto_register_field_array (proto_l2Dissector, hf, numhf );
        proto_register_subtree_array (ett, array_length (ett));
        register_dissector("l2_dissector", dissect_l2, proto_l2Dissector);
    }
}


/****************************************************************************
 * Function Name  :dissect_l2
 * Inputs         :tvbuff_t: *tvb,
 *                 packet_info: *pinfo,
 *                 proto_tree: *tree
 * Outputs        :
 * Returns        :None
 * Description    :This function performs the decoding of the fields
 *                 for LTE (dissects the packets presented
 *                 to it on Well Defined Port)
 ***************************************************************************/
void dissect_l2 (tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
    int offset = 0;
    uint32_t log_id = 0;
    int loop_counter = 1;
    int remaining_length = 0;
    int globalTick = 0;
    int globalTick_SFN = 0;
    int globalTick_SF = 0;
    struct tm *timestamp = NULL;
    int timestampSecP = 0;
    int timestampUsecP = 0;
    time_t t;

    char log_str[MAX_LOG_DIS_STR_LEN];
    uint16_t intfields[MAX_LOG_INT_VALUES] = {0};
    uint16_t floatfields[MAX_LOG_FLOAT_VALUES] = {0};
    uint16_t strfields[MAX_LOG_STR_VALUES] = {0};
    uint16_t hfidx = 0;

    VARINIT
    proto_item *l2_item = NULL;
    proto_tree *l2_tree = NULL;
    //log_id is now a 32 bit structure
    //tvb_get_ntohs returns 16 bits
    log_id = tvb_get_ntohs(tvb, offset);
    //log_id = (log_id << 16) | tvb_get_ntohs(tvb, offset+2);
    if (log_id <= LOG_MAX_ID && tree)
    {
        col_set_str(pinfo->cinfo, COL_PROTOCOL, "L2-BIN");
        if (check_col(pinfo->cinfo, COL_INFO))
        {
            memset(intfields, 0x0, sizeof(uint16_t)*MAX_LOG_INT_VALUES);
            memset(floatfields, 0x0, sizeof(uint16_t)*MAX_LOG_FLOAT_VALUES);
            memset(strfields, 0x0, sizeof(uint16_t)*MAX_LOG_STR_VALUES);
            hfidx = 0;
            WsToXmlGetDetails(log_id, log_str, MAX_LOG_DIS_STR_LEN,
                &hfidx, intfields, floatfields, strfields);
            col_add_fstr(pinfo->cinfo, COL_INFO, "%s", log_str);

        }
        do
        {
            memset(intfields, 0x0, sizeof(uint16_t)*MAX_LOG_INT_VALUES);
            memset(floatfields, 0x0, sizeof(uint16_t)*MAX_LOG_FLOAT_VALUES);
            memset(strfields, 0x0, sizeof(uint16_t)*MAX_LOG_STR_VALUES);
            hfidx = 0;

            log_id = 0;
            log_id = tvb_get_ntohs(tvb, offset);
            //log_id = (log_id << 16) | tvb_get_ntohs(tvb, offset+2);
            WsToXmlGetDetails(log_id, log_str, MAX_LOG_DIS_STR_LEN,
                &hfidx, intfields, floatfields, strfields);
            loop_counter = 1;
            offset_counter = 0;
            item = NULL;
            subtree = NULL;
            local_ptr_to_currently_added_item = NULL;

            l2_item = proto_tree_add_item(tree, hf_enb_lte_header, tvb, \
                offset, -1, ENC_NA);

            l2_tree = proto_item_add_subtree(l2_item, ett_enb);

            proto_tree_add_item(l2_tree, hf_enb_lte_header_log_id, tvb, \
                offset, sizeof(uint32_t), ENC_LITTLE_ENDIAN);
            offset += sizeof(uint32_t);

            timestampSecP = tvb_get_ntohl(tvb, offset);
            t = timestampSecP;
            timestamp = gmtime(&t);

            proto_tree_add_item(l2_tree, hf_enb_lte_header_timestampSec, \
                tvb, offset, sizeof(uint32_t), ENC_LITTLE_ENDIAN);
            proto_tree_add_text(l2_tree, tvb, offset, sizeof(uint32_t), \
                "[%04d-%02d-%02d/%02d:%02d:%02d]", timestamp->tm_year+1900, \
                timestamp->tm_mon+1, timestamp->tm_mday, timestamp->tm_hour, \
                timestamp->tm_min, timestamp->tm_sec);
            offset+=sizeof(uint32_t);

            timestampUsecP = tvb_get_ntohl(tvb, offset);

            proto_tree_add_item(l2_tree, hf_enb_lte_header_timestampUSec, \
                tvb, offset, sizeof(uint32_t), ENC_LITTLE_ENDIAN);
            proto_tree_add_text(l2_tree, tvb, offset, sizeof(uint32_t), \
                "[%03d]", (timestampUsecP) / 1000);
            offset+=sizeof(uint32_t);

            globalTick = tvb_get_ntohl(tvb, offset);

            globalTick_SFN = (globalTick/10)%1024;
            globalTick_SF = globalTick%10;

            proto_tree_add_uint(l2_tree, hf_enb_lte_header_globalticksfn, \
                tvb, offset, sizeof(uint32_t), globalTick_SFN);
            proto_tree_add_uint(l2_tree, hf_enb_lte_header_globalticksf, \
                tvb, offset, sizeof(uint32_t),globalTick_SF);
            offset+=sizeof(uint32_t);

            item = proto_tree_add_item(tree, hf_enb_lte_l2_bin_intf, tvb, \
                offset , -1, ENC_NA);
            subtree = proto_item_add_subtree(item, ett_enb_lte_header);
            local_ptr_to_currently_added_item = \
                local_ptr_to_currently_added_item;

            local_ptr_to_currently_added_item = proto_tree_add_item(subtree, \
                *(hf[hfidx].p_id), tvb, offset, \
                sizeof(uint32_t), ENC_LITTLE_ENDIAN);

            for(loop_counter = 1; loop_counter <= MAX_LOG_INT_VALUES; loop_counter++)
            {
                if(intfields[loop_counter - 1] != 0)
                {
                    local_ptr_to_currently_added_item =
                    proto_tree_add_item(subtree,
                        *(hf[intfields[loop_counter - 1]].p_id),
                        tvb, offset + offset_counter,
                        sizeof(int32_t), ENC_LITTLE_ENDIAN);
                }
                offset_counter += sizeof(int32_t);
            }
            for(loop_counter = 1; loop_counter <= MAX_LOG_STR_VALUES; loop_counter++)
            {
                if(strfields[loop_counter - 1] != 0)
                {
                    local_ptr_to_currently_added_item =
                    proto_tree_add_item(subtree,
                        *(hf[strfields[loop_counter - 1]].p_id),
                        tvb, offset + offset_counter,
                        MAX_LOG_STR_LEN, ENC_ASCII);
                }
                offset_counter += MAX_LOG_STR_LEN;
            }

            offset += (sizeof(int32_t)*(MAX_LOG_INT_VALUES) + \
                (MAX_LOG_STR_VALUES)*(MAX_LOG_STR_LEN));
            remaining_length = tvb_length_remaining(tvb, offset);
        }while (remaining_length >= sizeof(LogParamValues));
    }
    return;
}
