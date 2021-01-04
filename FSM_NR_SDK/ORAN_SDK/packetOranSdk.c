
/* packetOranSdk.c
 * Copyright (c) 2020 The Linux Foundation. All rights reserved.
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; version 2
 * of the License only
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <stdio.h>
#include <glib.h>
#include <math.h>
#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/dissectors/packet-mac-lte.h>
#include <epan/tvbuff-int.h>
#include <epan/tvbuff.h>
#include <epan/reassemble.h>
#include <epan/value_string.h>
#include <string.h>
#include <conio.h>
#include <math.h>
#include <string.h>

#include "packetOranSdk.h"

#define BIT_SIZE                    (8)
#define C_EXTENSION_SIZE            (2)
#define C_SECTIONTYPE1_SIZE         (2)
#define C_SECTIONTYPE03_SIZE        (6)
#define BINARY_BASE                 (2)
#define HDR_FIELD_SIZE_C            (27)
#define HDR_FIELD_SIZE_U            (22)
#define HEX_BASE                    (16)
#define READ_SIZE                   (2)
#define IQ_COUNT                    (12)
#define TRANSPORT_HEADER_OFFSET     (4)
#define PAYLOAD_OFFSET              (4)
#define SECTION_HEADER_PTR          (16)
#define NUM_SECTION_HEADER_FIELDS   (5)
#define IQ_SAMPLES_HEADER_INDEX     (3)
#define DISECTION_NUM_SIZE          (20)
#define IQ_BITWIDTH_PTR             (21)
#define DISPLAY_INDEX_START_POS     (16)

/*
 * Large values as size for arrays to store more no of fields
 * 273 prbs (with 12 I and 12 Q samples each) are possible along
 * with header fields and multiple sections possible in u plane.
 * So accordingly taken 27000 as size of array that will read the input.
 * 273(prbs) * 24(12 I and 12 Q samples) * 2 (max 2 bytes each) = ~ 13,104 bytes.
 * wireshark has hexadecimal dump, so 1 byte represented by 2 chars.
 * so 13,000 * 2 = 26,000.
 * also 16 bytes of header fields + multiple section headers in a single u plane.
 * keeping enough buffer for multiple sections and concatenated packets, taken size as 27,000.
 */
#define INPUT_ARRAY_SIZE            (27000)
#define BINARY_ARRAY_SIZE           (200)

/*
 * Large values as size for arrays to store more no of fields
 * 273 prbs are possible along with header fields and multiple
 * sections possible in u plane. So accordingly taken 14000 as
 * size of array that will store all the field values.
 * 273(prbs) * 24(12 I and 12 Q samples) = ~ 6,552 fields.
 * also 20 of header fields + multiple section headers in a single u plane.
 * keeping enough buffer for multiple sections and concatenated packets, taken size as 14,00.
 */
#define OUTPUT_ARRAY_SIZE           (14000)

guint binary_array[BINARY_ARRAY_SIZE];
guint iqsample_binary_array[BINARY_ARRAY_SIZE];

/*
 * Size of delay profile structure.
 * Will be used to skip buffer bytes that are for future use.
 */
#define SIZE_OF_DELAY_PROFILE_STRUCTURE (36)

// Global Declarations for U Plane Message
guint headerfields_array_u[HDR_FIELD_SIZE_U] = {4, 3, 1, 8, 16, 16, 8, 1, 7, 1, 3, 4, 8, 4,
                                                6, 6, 12, 1, 1, 10, 8, 0};
guint output_array_u[OUTPUT_ARRAY_SIZE];
guint headerfields_ptr_u = 0;
guint current_headersize_u = 0;
guint iqsample_size = 0;
guint output_array_ptr_u = 0;
guint iq_sample_bin_ptr = 0;
guint32 check = 0;

// Global Declarations for C Plane Message
/*
 * Taken 8000 as approximate size to store c plane extension values
 * such that multiple extensions values can be stored for a c plane.
 */
guint dump_array[8000];
guint output_array_C[OUTPUT_ARRAY_SIZE];
guint extension_fields[3] = {1, 7, 8};
guint extension_output[3];
guint headerfields_ptr_c = 0;
guint output_array_ptr_c = 0;
guint current_headersize_c = 0;
guint num_sections_c = 0;
guint ef_present = 0;
guint output_ptr = 0;
guint dump_ptr = 0;
guint extension_ptr = 0;
guint headerfields_array_c[HDR_FIELD_SIZE_C] = {4, 3, 1, 8, 16, 16, 8, 1, 7, 1, 3, 4,
                                                8, 4, 6, 6, 8, 8, 12, 1, 1, 10, 8,
                                                12, 4, 1, 15};

// Type 0 and 1 in C Plane Message
guint header_fields_type1[2] = {8, 8};
guint header_fields_type03[4] = {16, 8, 16, 8};
guint field_type1_output[2];
guint field_type03_output[4];

#define ORAN_MAX(a,b) (((a) > (b)) ? (a) : (b))
#define ORAN_MIN(a,b) (((a) < (b)) ? (a) : (b))

static double api_val_to_lgcl_val(gint32 val, double start_val, double delt)
{
    double res = 0;
    res = (start_val + delt * val);
    return res;
}
void proto_reg_handoff_oran_sdk(void)
{
    static gboolean initialized = FALSE;
    if (!initialized)
    {
        oran_sdk_handle = create_dissector_handle(dissect_oran_sdk, proto_oran_sdk);
    }
}

void proto_register_oran_sdk(void)
{

/*
 * A header field is something you can search/filter on.
 * We create a structure to register our fields. It consists of an
 * array of hf_register_info structures, each of which are of the format
 * {&(field id), {name, abbrev, type, display, strings, bitmask, blurb, HFILL}}.
 */
    static hf_register_info hf[] = {

    { &pnfPhyIndex,
    { "pnfPhyIndex", "oran_sdk.msg_data.pnfPhyIndex",
    FT_UINT16, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    { &tag,
    { " tag", "oran_sdk.msg_data.tag",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &length,
    { "length", "oran_sdk.msg_data.length",
    FT_UINT16, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    { &message_id,
    { "message_id", "oran_sdk.msg_data.message_id",
    FT_UINT8, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    { &phyId,
    { "phy Id", "oran_sdk.msg_data.phyId",
    FT_UINT16, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    { &numRows,
    { "numRows", "oran_sdk.msg_data.numRows",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numColumns,
    { "numColumns", "oran_sdk.msg_data.numColumns",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &digBeamValReal,
    { "digBeamValReal", "oran_sdk.msg_data.digBeamValReal",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &digBeamValImag,
    { "digBeamValImag", "oran_sdk.msg_data.digBeamValImag",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &bandwidth,
    { "bandwidth ", "oran_sdk.msg_data.bandwidth",
    FT_UINT16, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    {&msgLength,
    {"msgLength", "oran_sdk.msg_data.msgLength",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ecpriVersion,
    {"ecpriVersion", "oran_sdk.msg_data.ecpriVersion",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ecpriReserved,
    {"ecpriReserved", "oran_sdk.msg_data.ecpriReserved",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ecpriConcatenation,
    {"ecpriConcatenation", "oran_sdk.msg_data.ecpriConcatenation",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ecpriMessage,
    {"ecpriMessage", "oran_sdk.msg_data.ecpriMessage",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ecpriPayload,
    {"ecpriPayload", "oran_sdk.msg_data.ecpriPayload",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ecpriRtPcid,
    {"ecpriRtPcid", "oran_sdk.msg_data.ecpriRtPcid",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&sequenceid,
    {"sequenceid", "oran_sdk.msg_data.sequenceid",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&e_bit,
    {"e_bit", "oran_sdk.msg_data.e_bit",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&subSequenceid,
    {"subSequenceid", "oran_sdk.msg_data.subSequenceid",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dataDirection,
    {"dataDirection", "oran_sdk.msg_data.dataDirection",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&payloadVersion,
    {"payloadVersion", "oran_sdk.msg_data.payloadVersion",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&filterIndex,
    {"filterIndex", "oran_sdk.msg_data.filterIndex",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&frameId,
    {"frameId", "oran_sdk.msg_data.frameId",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&subframeId,
    {"subframeId", "oran_sdk.msg_data.subframeId",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&slotID,
    {"slotID", "oran_sdk.msg_data.slotID",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&startSymbolid,
    {"startSymbolid", "oran_sdk.msg_data.startSymbolid",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numberOfsections,
    {"numberOfsections", "oran_sdk.msg_data.numberOfsections",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&sectionType,
    {"sectionType", "oran_sdk.msg_data.sectionType",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&beamId,
    {"beamId", "oran_sdk.msg_data.beamId",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&symbolid,
    {"symbolid", "oran_sdk.msg_data.startSymbolid",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&iSample_1byte,
    {"iSample", "oran_sdk.msg_data.iSample_1byte",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&qSample_1byte,
    {"qSample", "oran_sdk.msg_data.qSample_1byte",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&iSample_2bytes,
    {"iSample", "oran_sdk.msg_data.iSample_2bytes",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&qSample_2bytes,
    {"qSample", "oran_sdk.msg_data.qSample_2bytes",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumberOfBeamIds,
    {"maxNumberOfBeamIds", "oran_sdk.msg_data.maxNumberOfBeamIds",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&initialBeamId,
    {"initialBeamId", "oran_sdk.msg_data.initialBeamId",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&frequencyGranularity,
    {"frequencyGranularity", "oran_sdk.msg_data.frequencyGranularity",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&timeGranularity,
    {"timeGranularity", "oran_sdk.msg_data.timeGranularity",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&sectionID,
    {"sectionId", "oran_sdk.msg_data.sectionId",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&rb,
    {"rb", "oran_sdk.msg_data.rb",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&symInc,
    {"symInc", "oran_sdk.msg_data.symInc",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&startPrbc,
    {"startPrbc", "oran_sdk.msg_data.startPrbc",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numPrbc,
    {"numPrbc", "oran_sdk.msg_data.numPrbc",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ef,
    {"ef", "oran_sdk.msg_data.ef",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&reMask,
    {"reMask", "oran_sdk.msg_data.reMask",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numSymbol,
    {"numSymbol", "oran_sdk.msg_data.numSymbol",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&startPrbu,
    {"startPrbu", "oran_sdk.msg_data.startPrbu",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numPrbu,
    {"numPrbu", "oran_sdk.msg_data.numPrbu",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&udCompHdr,
    {"udCompHdr", "oran_sdk.msg_data.udCompHdr",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&reserved,
    {"reserved", "oran_sdk.msg_data.reserved",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dump_value,
    {"dump_value", "oran_sdk.msg_data.dump_value",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&udCompParam,
    {"udCompParam", "oran_sdk.msg_data.udCompParam",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },

    // M Plane Message Field Identifiers
    {&msgId,
    {"msgId", "oran_sdk.msg_data.msgId",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&segmentNum,
    {"segmentNum", "oran_sdk.msg_data.segmentNum",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&flag,
    {"flag", "oran_sdk.msg_data.flag",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&sequenceNum,
    {"sequenceNum", "oran_sdk.msg_data.sequenceNum",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&timestamp,
    {"timestamp", "oran_sdk.msg_data.timestamp",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numPhy,
    {"numPhy", "oran_sdk.msg_data.numPhy",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&errorCode,
    {"errorCode", "oran_sdk.msg_data.errorCode",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numTlv,
    {"numTlv", "oran_sdk.msg_data.numTlv",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&pdu,
    {"pdu", "oran_sdk.msg_data.pdu",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numEntries,
    {"numEntries", "oran_sdk.msg_data.numEntries",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&slotid,
    {"slotid", "oran_sdk.msg_data.slotid",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&cpType,
    {"cpType", "oran_sdk.msg_data.cpType",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nFrameStructures,
    {"nFrameStructures", "oran_sdk.msg_data.nFrameStructures",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&supportedFrameStructures,
    {"supportedFrameStructures", "oran_sdk.msg_data.supportedFrameStructures",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&supportedRefLevelId,
    {"supportedRefLevelId", "oran_sdk.msg_data.supportedRefLevelId",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&protocol,
    {"protocol", "oran_sdk.msg_data.protocol",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ecpriConcatenationSupport,
    {"ecpriConcatenationSupport", "oran_sdk.msg_data.ecpriConcatenationSupport",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&protocolVersion,
    {"protocolVersion", "oran_sdk.msg_data.protocolVersion",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&mPlaneSupportedVersion,
    {"mPlaneSupportedVersion", "oran_sdk.msg_data.mPlaneSupportedVersion",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&cusPlaneSupportedVersion,
    {"cusPlaneSupportedVersion", "oran_sdk.msg_data.cusPlaneSupportedVersion",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&csf,
    {"csf", "oran_sdk.msg_data.csf",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&scsConfigType,
    {"scsConfigType", "oran_sdk.msg_data.scsConfigType",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ruCategory,
    {"ruCategory", "oran_sdk.msg_data.ruCategory",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&iqBitwidth,
    {"iqBitwidth", "oran_sdk.msg_data.iqBitwidth",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&compressionType,
    {"compressionType", "oran_sdk.msg_data.compressionType",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&compressionFormatId,
    {"compressionFormatId", "oran_sdk.msg_data.compressionFormatId",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&fsOffset,
    {"fsOffset", "oran_sdk.msg_data.fsOffset",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nSupportedReferenceLevel,
    {"nSupportedReferenceLevel", "oran_sdk.msg_data.nSupportedReferenceLevel",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&max,
    {"max", "oran_sdk.msg_data.max",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&min,
    {"min", "oran_sdk.msg_data.min",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&Split7xOption,
    {"Split7xOption", "oran_sdk.msg_data.Split7xOption",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nBand,
    {"nBand", "oran_sdk.msg_data.nBand",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&codebookConfigurationNg,
    {"codebookConfigurationNg", "oran_sdk.msg_data.codebookConfigurationNg",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&codebookConfigurationN1,
    {"codebookConfigurationN1", "oran_sdk.msg_data.codebookConfigurationN1",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&codebookConfigurationN2,
    {"codebookConfigurationN2", "oran_sdk.msg_data.codebookConfigurationN2",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&frameStructure,
    {"frameStructure", "oran_sdk.msg_data.frameStructure",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&timeOffset,
    {"timeOffset", "oran_sdk.msg_data.timeOffset",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nPrbPerScs,
    {"nPrbPerScs", "oran_sdk.msg_data.nPrbPerScs",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&scs,
    {"scs", "oran_sdk.msg_data.scs",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&lowLevelEndPointId,
    {"lowLevelEndPointId", "oran_sdk.msg_data.lowLevelEndPointId",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nUlFFTSamplingOffset,
    {"nUlFFTSamplingOffset", "oran_sdk.msg_data.nUlFFTSamplingOffset",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nonTimeManagedDelayEnabled,
    {"nonTimeManagedDelayEnabled", "oran_sdk.msg_data.nonTimeManagedDelayEnabled",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nTxCarrier,
    {"nTxCarrier", "oran_sdk.msg_data.nTxCarrier",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&carrierId,
    {"carrierId", "oran_sdk.msg_data.carrierId",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&duplexScheme,
    {"duplexScheme", "oran_sdk.msg_data.duplexScheme",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nRxCarrier,
    {"nRxCarrier", "oran_sdk.msg_data.nRxCarrier",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&elevationTiltGranularity,
    {"elevationTiltGranularity", "oran_sdk.msg_data.elevationTiltGranularity",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&azimuthTiltGranularity,
    {"azimuthTiltGranularity", "oran_sdk.msg_data.azimuthTiltGranularity",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&beamDomain,
    {"beamDomain", "oran_sdk.msg_data.beamDomain",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&largeMTUSupported,
    {"largeMTUSupported", "oran_sdk.msg_data.largeMTUSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&mixedNumerologySupporte,
    {"mixedNumerologySupporte", "oran_sdk.msg_data.mixedNumerologySupporte",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ruSupportedCategoryA,
    {"ruSupportedCategoryA", "oran_sdk.msg_data.ruSupportedCategoryA",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ruSupportedCategoryB,
    {"ruSupportedCategoryB", "oran_sdk.msg_data.ruSupportedCategoryB",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dataPathDelayDl,
    {"dataPathDelayDl", "oran_sdk.msg_data.dataPathDelayDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dataPathDelayUl,
    {"dataPathDelayUl", "oran_sdk.msg_data.dataPathDelayUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numberOfRuPorts,
    {"numberOfRuPorts", "oran_sdk.msg_data.numberOfRuPorts",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numberOfSpatialStreams,
    {"numberOfSpatialStreams", "oran_sdk.msg_data.numberOfSpatialStreams",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxPowerPerPaAntenna,
    {"maxPowerPerPaAntenna", "oran_sdk.msg_data.maxPowerPerPaAntenna",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minPowerPerPaAntenna,
    {"minPowerPerPaAntenna", "oran_sdk.msg_data.minPowerPerPaAntenna",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&fronthaulSplitOption,
    {"fronthaulSplitOption", "oran_sdk.msg_data.fronthaulSplitOption",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dynamicCompressionSupported,
    {"dynamicCompressionSupported",
    "oran_sdk.msg_data.dynamicCompressionSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&realtimeVariableBitWidthSupported,
    {"realtimeVariableBitWidthSupported",
    "oran_sdk.msg_data.realtimeVariableBitWidthSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nCompresionMethod,
    {"nCompresionMethod", "oran_sdk.msg_data.nCompresionMethod",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&varBitWidthPerChannelSupported,
    {"varBitWidthPerChannelSupported",
    "oran_sdk.msg_data.varBitWidthPerChannelSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&symincSupported,
    {"symincSupported", "oran_sdk.msg_data.symincSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&energySavingByTransmissionBlanks,
    {"energySavingByTransmissionBlanks",
    "oran_sdk.msg_data.energySavingByTransmissionBlanks",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dynamicTransportDelayManagementSupported,
    {"dynamicTransportDelayManagementSupported",
    "oran_sdk.msg_data.dynamicTransportDelayManagementSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nBandSupported,
    {"nBandSupported", "oran_sdk.msg_data.nBandSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumComponentCarriers,
    {"maxNumComponentCarriers", "oran_sdk.msg_data.maxNumComponentCarriers",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumSectors,
    {"maxNumSectors", "oran_sdk.msg_data.maxNumSectors",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nTxEndPoints,
    {"nTxEndPoints", "oran_sdk.msg_data.nTxEndPoints",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nSectionTypeExtensions,
    {"nSectionTypeExtensions", "oran_sdk.msg_data.nSectionTypeExtensions",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nSupportedSectionTypes,
    {"nSupportedSectionTypes", "oran_sdk.msg_data.nSupportedSectionTypes",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&supportedSectionExtensions,
    {"supportedSectionExtensions", "oran_sdk.msg_data.supportedSectionExtensions",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&supportedFrameStructure,
    {"supportedFrameStructure", "oran_sdk.msg_data.supportedFrameStructure",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&refGain,
    {"refGain", "oran_sdk.msg_data.refGain",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&managedDelaySupport,
    {"managedDelaySupport", "oran_sdk.msg_data.managedDelaySupport",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&multipleNumerologySupported,
    {"multipleNumerologySupported",
    "oran_sdk.msg_data.multipleNumerologySupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxControlSectionsPerDataSection,
    {"maxControlSectionsPerDataSection",
    "oran_sdk.msg_data.maxControlSectionsPerDataSection",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nRxEndPoints,
    {"nRxEndPoints", "oran_sdk.msg_data.nRxEndPoints",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&rtBfWeightsUpdateSupport,
    {"rtBfWeightsUpdateSupport", "oran_sdk.msg_data.rtBfWeightsUpdateSupport",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&beamformingType,
    {"beamformingType", "oran_sdk.msg_data.beamformingType",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&bfTroughAttributesSupported,
    {"bfTroughAttributesSupported",
    "oran_sdk.msg_data.bfTroughAttributesSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&bfTroughUeChannelInfoSupported,
    {"bfTroughUeChannelInfoSupported",
    "oran_sdk.msg_data.bfTroughUeChannelInfoSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&mixedNumerologySupported,
    {"mixedNumerologySupported", "oran_sdk.msg_data.mixedNumerologySupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nScsDelayBandwidth,
    {"nScsDelayBandwidth", "oran_sdk.msg_data.nScsDelayBandwidth",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minimumSupportedElevationTilt,
    {"minimumSupportedElevationTilt",
    "oran_sdk.msg_data.minimumSupportedElevationTilt",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maximumSupportedElevationTilt,
    {"maximumSupportedElevationTilt",
    "oran_sdk.msg_data.maximumSupportedElevationTilt",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minimumSupportedAzimuthTilt,
    {"minimumSupportedAzimuthTilt",
    "oran_sdk.msg_data.minimumSupportedAzimuthTilt",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maximumSupportedAzimuthTilt,
    {"maximumSupportedAzimuthTilt",
    "oran_sdk.msg_data.maximumSupportedAzimuthTilt",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&bandNumber,
    {"bandNumber", "oran_sdk.msg_data.bandNumber",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nTxEndpoints,
    {"nTxEndpoints", "oran_sdk.msg_data.nTxEndpoints",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&cpLength,
    {"cpLength", "oran_sdk.msg_data.cpLength",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&cpLengthOther,
    {"cpLengthOther", "oran_sdk.msg_data.cpLengthOther",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numberOfPrb,
    {"numberOfPrb", "oran_sdk.msg_data.numberOfPrb",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&oDUPortBitmask,
    {"oDUPortBitmask", "oran_sdk.msg_data.oDUPortBitmask",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&bandSectorBitmask,
    {"bandSectorBitmask", "oran_sdk.msg_data.bandSectorBitmask",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ccidBitmask,
    {"ccidBitmask", "oran_sdk.msg_data.ccidBitmask",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ruPortBitmask,
    {"ruPortBitmask", "oran_sdk.msg_data.ruPortBitmask",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&eAxCId,
    {"eAxCId", "oran_sdk.msg_data.eAxCId",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nRxEndpoints,
    {"nRxEndpoints", "oran_sdk.msg_data.nRxEndpoints",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ulFFTSamplingOffset,
    {"ulFFTSamplingOffset", "oran_sdk.msg_data.ulFFTSamplingOffset",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&downlinkSfnOffset,
    {"downlinkSfnOffset", "oran_sdk.msg_data.downlinkSfnOffset",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxEcpriMsgSize,
    {"maxEcpriMsgSize", "oran_sdk.msg_data.maxEcpriMsgSize",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumCarriersDl,
    {"maxNumCarriersDl", "oran_sdk.msg_data.maxNumCarriersDl",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumCarriersUl,
    {"maxNumCarriersUl", "oran_sdk.msg_data.maxNumCarriersUl",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumBands,
    {"maxNumBands", "oran_sdk.msg_data.maxNumBands",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumerologyChangeDuration,
    {"maxNumerologyChangeDuration",
    "oran_sdk.msg_data.maxNumerologyChangeDuration",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxSectionsPerSymbol,
    {"maxSectionsPerSymbol", "oran_sdk.msg_data.maxSectionsPerSymbol",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxSectionsPerSlot,
    {"maxSectionsPerSlot", "oran_sdk.msg_data.maxSectionsPerSlot",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxBeamsPerSymbol,
    {"maxBeamsPerSymbol", "oran_sdk.msg_data.maxBeamsPerSymbol",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxBeamsPerSlot,
    {"maxBeamsPerSlot", "oran_sdk.msg_data.maxBeamsPerSlot",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxPrbPerSymbol,
    {"maxPrbPerSymbol", "oran_sdk.msg_data.maxPrbPerSymbol",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&prbCapacityAllocationGranularity,
    {"prbCapacityAllocationGranularity",
    "oran_sdk.msg_data.prbCapacityAllocationGranularity",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNumerologiesPerSymbol,
    {"maxNumerologiesPerSymbol",
    "oran_sdk.msg_data.maxNumerologiesPerSymbol",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxManagedDelayEndpoints,
    {"maxManagedDelayEndpoints",
    "oran_sdk.msg_data.maxManagedDelayEndpoints",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxNonManagedDelayEndpoints,
    {"maxNonManagedDelayEndpoints",
    "oran_sdk.msg_data.maxNonManagedDelayEndpoints",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&endPointId,
    {"endPointId", "oran_sdk.msg_data.endPointId",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numberOfBeams,
    {"numberOfBeams", "oran_sdk.msg_data.numberOfBeams",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&runTimeTiltOffsetSupported,
    {"runTimeTiltOffsetSupported",
    "oran_sdk.msg_data.runTimeTiltOffsetSupported",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ta3Min,
    {"ta3Min", "oran_sdk.msg_data.ta3Min",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ta3Max,
    {"ta3Max", "oran_sdk.msg_data.ta3Max",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t2aMinCpUl,
    {"t2aMinCpUl", "oran_sdk.msg_data.t2aMinCpUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t2aMaxCpUl,
    {"t2aMaxCpUl", "oran_sdk.msg_data.t2aMaxCpUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&offsetToAbsoluteFrequencyCenter,
    {"offsetToAbsoluteFrequencyCenter",
    "oran_sdk.msg_data.offsetToAbsoluteFrequencyCenter",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&absoluteFrequencyCenter,
    {"absoluteFrequencyCenter", "oran_sdk.msg_data.absoluteFrequencyCenter",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&downlinkRadioFrameOffset,
    {"downlinkRadioFrameOffset", "oran_sdk.msg_data.downlinkRadioFrameOffset",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&nTaOffset,
    {"nTaOffset", "oran_sdk.msg_data.nTaOffset",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t1aMaxUp,
    {"t1aMaxUp", "oran_sdk.msg_data.t1aMaxUp",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&txMax,
    {"txMax", "oran_sdk.msg_data.txMax",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ta4Max,
    {"ta4Max", "oran_sdk.msg_data.ta4Max",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&rxMax,
    {"rxMax", "oran_sdk.msg_data.rxMax",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t12Min,
    {"t12Min", "oran_sdk.msg_data.t12Min",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t12Max,
    {"t12Max", "oran_sdk.msg_data.t12Max",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t34Min,
    {"t34Min", "oran_sdk.msg_data.t34Min",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t34Max,
    {"t34Max", "oran_sdk.msg_data.t34Max",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxSupportedFrequencyDl,
    {"maxSupportedFrequencyDl", "oran_sdk.msg_data.maxSupportedFrequencyDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minSupportedFrequencyDl,
    {"minSupportedFrequencyDl", "oran_sdk.msg_data.minSupportedFrequencyDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxSupportedBandwidthDl,
    {"maxSupportedBandwidthDl", "oran_sdk.msg_data.maxSupportedBandwidthDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxCarrierBandwidthDl,
    {"maxCarrierBandwidthDl", "oran_sdk.msg_data.maxCarrierBandwidthDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minCarrierBandwidthDl,
    {"minCarrierBandwidthDl", "oran_sdk.msg_data.minCarrierBandwidthDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxSupportedFrequencyUl,
    {"maxSupportedFrequencyUl", "oran_sdk.msg_data.maxSupportedFrequencyUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minSupportedFrequencyUl,
    {"minSupportedFrequencyUl", "oran_sdk.msg_data.minSupportedFrequencyUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxSupportedBandwidthUl,
    {"maxSupportedBandwidthUl", "oran_sdk.msg_data.maxSupportedBandwidthUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxCarrierBandwidthUl,
    {"maxCarrierBandwidthUl", "oran_sdk.msg_data.maxCarrierBandwidthUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minCarrierBandwidthUl,
    {"minCarrierBandwidthUl", "oran_sdk.msg_data.minCarrierBandwidthUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxPowerPerAntenna,
    {"maxPowerPerAntenna", "oran_sdk.msg_data.maxPowerPerAntenna",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&minPowerPerAntenna,
    {"minPowerPerAntenna", "oran_sdk.msg_data.minPowerPerAntenna",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&centerOfChannelBandwidth,
    {"centerOfChannelBandwidth", "oran_sdk.msg_data.centerOfChannelBandwidth",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&channelBandwidth,
    {"channelBandwidth", "oran_sdk.msg_data.channelBandwidth",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&gain,
    {"gain", "oran_sdk.msg_data.gain",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&gainCorrection,
    {"gainCorrection", "oran_sdk.msg_data.gainCorrection",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&supportedBandwidthDl,
    {"supportedBandwidthDl", "oran_sdk.msg_data.supportedBandwidthDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&supportedBandwidthUl,
    {"supportedBandwidthUl", "oran_sdk.msg_data.supportedBandwidthUl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t2aMinUp,
    {"t2aMinUp", "oran_sdk.msg_data.t2aMinUp",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t2aMaxUp,
    {"t2aMaxUp", "oran_sdk.msg_data.t2aMaxUp",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t2aMinCpDl,
    {"t2aMinCpDl", "oran_sdk.msg_data.t2aMinCpDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&t2aMaxCpDl,
    {"t2aMaxCpDl", "oran_sdk.msg_data.t2aMaxCpDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&tcpAdvDl,
    {"tcpAdvDl", "oran_sdk.msg_data.tcpAdvDl",
    FT_UINT32, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&rxOnTime,
    {"rxOnTime", "oran_sdk.msg_data.rxOnTime",
    FT_UINT64, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&rxEarly,
    {"rxEarly", "oran_sdk.msg_data.rxEarly",
    FT_UINT64, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&rxLate,
    {"rxLate", "oran_sdk.msg_data.rxLate",
    FT_UINT64, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&rxPktDuplicate,
    {"rxPktDuplicate", "oran_sdk.msg_data.rxPktDuplicate",
    FT_UINT64, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&totalMsgRcvd,
    {"totalMsgRcvd", "oran_sdk.msg_data.totalMsgRcvd",
    FT_UINT64, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&uplaneButNoCplane,
    {"uplaneButNoCplane", "oran_sdk.msg_data.uplaneButNoCplane",
    FT_UINT64, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&maxEcpriMsgSizeFh,
    {"maxEcpriMsgSizeFh", "oran_sdk.msg_data.maxEcpriMsgSizeFh",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&compresionMethodId,
    {"compresionMethodId", "oran_sdk.msg_data.compresionMethodId",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&resetRequest,
    {"resetRequest", "oran_sdk.msg_data.resetRequest",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&scheduledSfn,
    {"scheduledSfn", "oran_sdk.msg_data.scheduledSfn",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&scheduledSlot,
    {"scheduledSlot", "oran_sdk.msg_data.scheduledSlot",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dropDueToAnyOtherReason,
    {"dropDueToAnyOtherReason", "oran_sdk.msg_data.dropDueToAnyOtherReason",
    FT_UINT64, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&dlCplaneReceiveWindowDefinition ,
    {"dlCplaneReceiveWindowDefinition", "oran_sdk.msg_data.dlCplaneReceiveWindowDefinition",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&ulCplaneReceiveWindowDefinition ,
    {"ulCplaneReceiveWindowDefinition", "oran_sdk.msg_data.ulCplaneReceiveWindowDefinition",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&tddUlDlConfigSupport,
    {"tddUlDlConfigSupport", "oran_sdk.msg_data.tddUlDlConfigSupport",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&tddUlDlConfigUpdateLeadingTime,
    {"tddUlDlConfigUpdateLeadingTime", "oran_sdk.msg_data.tddUlDlConfigUpdateLeadingTime",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&tddUlDlConfigInd,
    {"tddUlDlConfigInd", "oran_sdk.msg_data.tddUlDlConfigInd",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&targetSfn,
    {"targetSfn", "oran_sdk.msg_data.targetSfn",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numTddUlDlPatterns,
    {"numTddUlDlPatterns", "oran_sdk.msg_data.numTddUlDlPatterns",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&transmissionPeriodicity,
    {"transmissionPeriodicity", "oran_sdk.msg_data.transmissionPeriodicity",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numDlSlots,
    {"numDlSlots", "oran_sdk.msg_data.numDlSlots",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numDlSymbols,
    {"numDlSymbols", "oran_sdk.msg_data.numDlSymbols",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numUlSlots,
    {"numUlSlots", "oran_sdk.msg_data.numUlSlots",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&numUlSymbols,
    {"numUlSymbols", "oran_sdk.msg_data.numUlSymbols",
    FT_UINT8, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    {&exponent,
    {"exponent", "oran_sdk.msg_data.exponent",
    FT_UINT16, BASE_HEX, NULL, 0x00, NULL, HFILL } },
    };

    static gint *ett[] = {
    &ett_oran_sdk_msg_header,
    &ett_oran_sdk_msg_data,
    &ett_oran_sdk_msg_data_subtree1,
    &ett_oran_sdk_msg_data_subtree2,
    &ett_oran_sdk_msg_data_subtree3,
    &ett_oran_sdk_msg_data_subtree4,
    &ett_oran_sdk_msg_data_subtree5,
    &ett_oran_sdk_msg_data_subtree6,
    &ett_oran_sdk_msg_data_subtree7,
    &ett_oran_sdk_msg_data_subtree8,
    &ett_oran_sdk_msg_data_subtree9,
    &ett_msg_fragment,
    &ett_msg_fragments
    };
    module_t *oran_sdk_module;
    proto_oran_sdk = proto_register_protocol("ORAN SDK Protocol", "* ORAN SDK *",
          "oran_sdk");
    proto_register_field_array(proto_oran_sdk, hf, array_length(hf));
    proto_register_subtree_array(ett, array_length(ett));
    register_dissector("oran_sdk", dissect_oran_sdk, proto_oran_sdk);
    oran_sdk_module = prefs_register_protocol(proto_oran_sdk, NULL);

    /* Drop down for user to select IQ bitwidth */
    prefs_register_enum_preference(oran_sdk_module, "iq_bitwidth",
    "Use iq bitwidth", "Choose Iq bitwidth ",
    &global_oran_sdk_iq_bitwidth_val, global_oran_sdk_iq_bitwidth_enum, FALSE);
}

void dissect_ORAN_E_PNF_CAPABILITY_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *item;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    item = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CAPABILITY_REQ");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }
    return;
}

void dissect_ORAN_E_PNF_CAPABILITY_RSP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var, loop_var1, loop_var2, loop_var3;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_tree *oran_sdk_msg_dsc3 = NULL;
    proto_tree *oran_sdk_msg_dsc4 = NULL;
    proto_tree *oran_sdk_msg_dsc5 = NULL;
    proto_tree *oran_sdk_msg_dsc6 = NULL;
    proto_tree *oran_sdk_msg_dsc7 = NULL;
    proto_tree *oran_sdk_msg_dsc8 = NULL;
    proto_tree *oran_sdk_msg_dsc9 = NULL;
    proto_item *item;
    proto_item *ti1, *ti2, *ti3, *ti4, *ti5, *ti6, *ti7, *ti8;

    guint32 beam_type = 0, num_section_type = 0;
    guint num_tlv, num_tx_carriers, num_structures;
    guint num_compression_method, num_extension, num_delay_bw, num_supported_ref_list;
    guint num_band_support, num_rx_carrier, num_phy, num_endpoints;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    item = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CAPABILITY_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ORAN_T_TLV");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numTlv, tvb, *plen, 2, val);
    *plen += 2;

    num_tlv = val;

    for(loop_var = 0; loop_var < num_tlv; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "tlv[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, tag, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "phyCapabilityParam");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
            ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, cpType, tvb, *plen, 1, val);
        *plen += 1;

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "frameStructuresCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
            ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, nFrameStructures, tvb, *plen, 1, val);
        *plen += 1;

        num_structures = val;

        for(loop_var1 = 0; loop_var1 < num_structures; loop_var1++)
        {
            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                tvb, *plen, 1, "supportedFrameStructures[%d]", loop_var1);
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                ett_oran_sdk_msg_data_subtree4);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, supportedFrameStructures,
                tvb, *plen, 1, val);
            *plen += 1;
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 2, "oranOperationalCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
            ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, mPlaneSupportedVersion,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3,
            cusPlaneSupportedVersion, tvb, *plen, 1, val);
        *plen += 1;

        ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
            tvb, *plen, 0, "supportedHeader");
        oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
            ett_oran_sdk_msg_data_subtree4);

        ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
            tvb, *plen, 3, "cPlaneHeader");
        oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
            ett_oran_sdk_msg_data_subtree5);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, protocol, tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, ecpriConcatenationSupport,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, protocolVersion,
            tvb, *plen, 1, val);
        *plen += 1;

        ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
            tvb, *plen, 3, "uPlaneHeader");
        oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
            ett_oran_sdk_msg_data_subtree5);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, protocol, tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, ecpriConcatenationSupport,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, protocolVersion,
            tvb, *plen, 1, val);
        *plen += 1;

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "oranInterfacesCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
            ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, largeMTUSupported,
            tvb, *plen, 1, val);
        *plen += 1;

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 0, "oranModuleCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
            ett_oran_sdk_msg_data_subtree3);

        ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
            tvb, *plen, 17, "oranRuCapability");
        oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
            ett_oran_sdk_msg_data_subtree4);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, mixedNumerologySupported,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, scsConfigType, tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, ruSupportedCategoryA,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, ruSupportedCategoryB,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, numberOfRuPorts,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, numberOfSpatialStreams,
            tvb, *plen, 1, val);
        *plen += 1;

        val = oran_tvb_get_ntohl(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, maxPowerPerPaAntenna,
            tvb, *plen, 4, val);
        *plen += 4;

        val = oran_tvb_get_ntohl(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, minPowerPerPaAntenna,
            tvb, *plen, 4, val);
        *plen += 4;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, fronthaulSplitOption,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, energySavingByTransmissionBlanks,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4,
            dynamicTransportDelayManagementSupported, tvb, *plen, 1, val);
        *plen += 1;

        ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
            tvb, *plen, 4, "formatOfIQSample");
        oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5, ett_oran_sdk_msg_data_subtree5);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, dynamicCompressionSupported,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, realtimeVariableBitWidthSupported,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, varBitWidthPerChannelSupported,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, symincSupported, tvb, *plen, 1, val);
        *plen += 1;

        ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
            tvb, *plen, 1, "dlCompressionMethodSupportedList");
        oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6, ett_oran_sdk_msg_data_subtree6);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc6, nCompresionMethod, tvb, *plen, 1, val);
        *plen += 1;

        num_compression_method = val;

        for(loop_var1 = 0; loop_var1 < num_compression_method; loop_var1++)
        {
            ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6, proto_oran_sdk,
                tvb, *plen, 4, "compresionMethod[%d]", loop_var1);
            oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                ett_oran_sdk_msg_data_subtree7);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, iqBitwidth, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, compressionType,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, compressionFormatId, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, fsOffset, tvb, *plen, 1, val);
            *plen += 1;
        }

        ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
            tvb, *plen, 1, "ulCompressionMethodSupportedList");
        oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
            ett_oran_sdk_msg_data_subtree6);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc6, nCompresionMethod,
            tvb, *plen, 1, val);
        *plen += 1;

        num_compression_method = val;

        for(loop_var1 = 0; loop_var1 < num_compression_method; loop_var1++)
        {
            ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6, proto_oran_sdk,
                tvb, *plen, 4, "compresionMethod[%d]", loop_var1);
            oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                ett_oran_sdk_msg_data_subtree7);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, iqBitwidth, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, compressionType,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, compressionFormatId, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, fsOffset, tvb, *plen, 1, val);
            *plen += 1;
        }

        ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
            tvb, *plen, 1, "supportedRefLevelList");
        oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5, ett_oran_sdk_msg_data_subtree5);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, nSupportedReferenceLevel,
            tvb, *plen, 1, val);
        *plen += 1;

        num_supported_ref_list = val;

        for(loop_var1 = 0; loop_var1 < num_supported_ref_list; loop_var1++)
        {
            ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
                tvb, *plen, 8, "nupportedReferenceLevel[%d]", loop_var1);
            oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                ett_oran_sdk_msg_data_subtree6);

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, min, tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, max, tvb, *plen, 4, val);
            *plen += 4;
        }

        ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
            tvb, *plen, 1, "oranBandCapability");
        oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree4);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, nBandSupported, tvb, *plen, 1, val);
        *plen += 1;

        num_band_support = val;

        for(loop_var1 = 0; loop_var1 < num_band_support; loop_var1++)
        {
            ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                tvb, *plen, 55, "bandCapability[%d]", loop_var1);
            oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                ett_oran_sdk_msg_data_subtree5);

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, bandNumber, tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSupportedFrequencyDl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, minSupportedFrequencyDl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSupportedBandwidthDl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumCarriersDl,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxCarrierBandwidthDl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, minCarrierBandwidthDl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSupportedFrequencyUl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, minSupportedFrequencyUl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSupportedBandwidthUl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumCarriersUl,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxCarrierBandwidthUl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, minCarrierBandwidthUl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumComponentCarriers,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumBands, tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumSectors,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxPowerPerAntenna,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, minPowerPerAntenna,
                tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, codebookConfigurationNg,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, codebookConfigurationN1,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, codebookConfigurationN2,
                tvb, *plen, 1, val);
            *plen += 1;
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "oranDelayManagementCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, nScsDelayBandwidth, tvb, *plen, 1, val);
        *plen += 1;

        num_delay_bw = val;

        for(loop_var1 = 0; loop_var1 < num_delay_bw; loop_var1++)
        {
            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                tvb, *plen, 13, "bandwidthScsDelay[%d]", loop_var1);
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree4);

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, bandwidth, tvb, *plen, 4, val);
            *plen += 4;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, scsConfigType, tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, dataPathDelayDl, tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, dataPathDelayUl, tvb, *plen, 4, val);
            *plen += 4;

            ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                tvb, *plen, 0, "ruDelayProfile", loop_var1);
            oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5, ett_oran_sdk_msg_data_subtree5);

            for(loop_var2 = 0; loop_var2 < ORAN_MAX_SUPPORTED_CONFIGURATION; loop_var2++)
            {
                ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
                    tvb, *plen, 36, "config[%d]", loop_var2);
                oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6, ett_oran_sdk_msg_data_subtree5);
                val = oran_tvb_get_ntohl(tvb, *plen);

                proto_tree_add_uint(oran_sdk_msg_dsc6, t2aMinUp, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, t2aMaxUp, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, t2aMinCpDl, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, t2aMaxCpDl, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, tcpAdvDl, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, ta3Min, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, ta3Max, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, t2aMinCpUl, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc6, t2aMaxCpUl, tvb, *plen, 4, val);
                *plen += 4;
            }

            /* Skipping bytes equal to 2 delay profiles */
            *plen += 2 * SIZE_OF_DELAY_PROFILE_STRUCTURE;
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "oranTxEndPointCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, nTxEndPoints, tvb, *plen, 1, val);
        *plen += 1;

        num_endpoints = val;

        for(loop_var1 = 0; loop_var1 < num_endpoints; loop_var1++)
        {
            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                tvb, *plen, 0, "featureSetsTxEndPoint[%d]", loop_var1);
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                ett_oran_sdk_msg_data_subtree4);

            ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                tvb, *plen, 29, "endPointTypes");
            oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                ett_oran_sdk_msg_data_subtree5);

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, endPointId, tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, supportedFrameStructure,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, supportedRefLevelId,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, managedDelaySupport,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, multipleNumerologySupported,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumerologyChangeDuration,
                tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxControlSectionsPerDataSection,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSectionsPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSectionsPerSlot,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxBeamsPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxBeamsPerSlot,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxPrbPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, prbCapacityAllocationGranularity,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumerologiesPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxManagedDelayEndpoints,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNonManagedDelayEndpoints,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, bandNumber, tvb, *plen, 2, val);
            *plen += 2;

            ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
                tvb, *plen, 2, "supportedSectionTypes");
            oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                ett_oran_sdk_msg_data_subtree6);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, nSupportedSectionTypes, tvb, *plen, 1, val);
            *plen += 1;

            num_section_type = val;

            for(loop_var2 = 0; loop_var2 < num_section_type; loop_var2++)
            {
                ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6, proto_oran_sdk,
                    tvb, *plen, 2, "supportedSectionType[%d]", loop_var2);
                oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                    ett_oran_sdk_msg_data_subtree7);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, sectionType,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, nSectionTypeExtensions,
                    tvb, *plen, 1, val);
                *plen += 1;

                num_extension = val;

                for(loop_var3 = 0; loop_var3 < num_extension; loop_var3++)
                {
                    ti8 = proto_tree_add_protocol_format(oran_sdk_msg_dsc7, proto_oran_sdk,
                        tvb, *plen, 1, "supportedSectionExtensions[%d]", loop_var3);
                    oran_sdk_msg_dsc8 = proto_item_add_subtree(ti8,
                        ett_oran_sdk_msg_data_subtree8);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc8, supportedSectionExtensions,
                        tvb, *plen, 1, val);
                    *plen += 1;
                }
            }
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "oranRxEndPointCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, nRxEndPoints, tvb, *plen, 1, val);
        *plen += 1;

        num_endpoints = val;

        for(loop_var1 = 0; loop_var1 < num_endpoints; loop_var1++)
        {
            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                tvb, *plen, 0, "featureSetsRxEndPoint[%d]", loop_var1);
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree4);

            ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                tvb, *plen, 29, "endPointTypes");
            oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5, ett_oran_sdk_msg_data_subtree5);

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, endPointId, tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, supportedFrameStructure,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, supportedRefLevelId,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, managedDelaySupport,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, multipleNumerologySupported,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumerologyChangeDuration,
                tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxControlSectionsPerDataSection,
                tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSectionsPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxSectionsPerSlot,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxBeamsPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxBeamsPerSlot,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxPrbPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, prbCapacityAllocationGranularity,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNumerologiesPerSymbol,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxManagedDelayEndpoints,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, maxNonManagedDelayEndpoints,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc5, bandNumber, tvb, *plen, 2, val);
            *plen += 2;

            ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
                tvb, *plen, 1, "supportedSectionTypes");
            oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                ett_oran_sdk_msg_data_subtree6);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, nSupportedSectionTypes, tvb, *plen, 1, val);
            *plen += 1;

            num_section_type = val;

            for(loop_var2 = 0; loop_var2 < num_section_type; loop_var2++)
            {
                ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6, proto_oran_sdk,
                    tvb, *plen, 2, "supportedSectionType[%d]", loop_var2);
                oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                    ett_oran_sdk_msg_data_subtree7);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, sectionType,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, nSectionTypeExtensions,
                    tvb, *plen, 1, val);
                *plen += 1;

                num_extension = val;

                for(loop_var3 = 0; loop_var3 < num_extension; loop_var3++)
                {
                    ti8 = proto_tree_add_protocol_format(oran_sdk_msg_dsc7, proto_oran_sdk,
                        tvb, *plen, 1, "supportedSectionExtensions[%d]", loop_var3);
                    oran_sdk_msg_dsc8 = proto_item_add_subtree(ti8,
                        ett_oran_sdk_msg_data_subtree8);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc8, supportedSectionExtensions,
                        tvb, *plen, 1, val);
                    *plen += 1;
                }
            }
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "oranTxCarrierCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, nTxCarrier, tvb, *plen, 1, val);
        *plen += 1;

        num_tx_carriers = val;

        for(loop_var1 = 0; loop_var1 < num_band_support; loop_var1++)
        {
            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                tvb, *plen, 8, "featureSetsTxCarrier[%d]", loop_var1);
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree4);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, carrierId, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, duplexScheme, tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, supportedBandwidthDl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, bandNumber, tvb, *plen, 2, val);
            *plen += 2;
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 1, "oranRxCarrierCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, nRxCarrier, tvb, *plen, 1, val);
        *plen += 1;

        num_rx_carrier = val;

        for(loop_var1 = 0; loop_var1 < num_rx_carrier; loop_var1++)
        {
            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                tvb, *plen, 8, "featureSetsRxCarrier[%d]", loop_var1);
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree4);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, carrierId, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, duplexScheme, tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, supportedBandwidthUl,
                tvb, *plen, 4, val);
            *plen += 4;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, bandNumber, tvb, *plen, 2, val);
            *plen += 2;
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 2, "oranBeamformingCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, bfTroughAttributesSupported,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, bfTroughUeChannelInfoSupported,
            tvb, *plen, 1, val);
        *plen += 1;

        ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
            tvb, *plen, 13, "bfBeamTilt");
        oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree3);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, bandNumber, tvb, *plen, 2, val);
        *plen += 2;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, elevationTiltGranularity,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, azimuthTiltGranularity,
            tvb, *plen, 1, val);
        *plen += 1;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, minimumSupportedElevationTilt,
            tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, maximumSupportedElevationTilt,
            tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, minimumSupportedAzimuthTilt,
            tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, maximumSupportedAzimuthTilt,
            tvb, *plen, 2, val);
        *plen += 2;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, runTimeTiltOffsetSupported,
            tvb, *plen, 1, val);
        *plen += 1;

        ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
            tvb, *plen, 2, "bfBandConfig");
        oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree4);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc4, bandNumber, tvb, *plen, 2, val);
        *plen += 2;

        ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
            tvb, *plen, 4, "staticProperties");
        oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5, ett_oran_sdk_msg_data_subtree5);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, rtBfWeightsUpdateSupport,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, beamformingType, tvb, *plen, 1, val);
        *plen += 1;

        beam_type = val;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc5, numberOfBeams, tvb, *plen, 2, val);
        *plen += 2;

        ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
            tvb, *plen, 0, "beamDomain[%d]", loop_var1);
        oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6, ett_oran_sdk_msg_data_subtree6);

        if(beam_type == ORAN_E_BEAMFORMING_TYPE_FREQUENCY)
        {
            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, maxNumberOfBeamIds,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, initialBeamId, tvb, *plen, 2, val);
            *plen += 2;

            ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6, proto_oran_sdk,
                tvb, *plen, 1, "compresionMethod");
            oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                ett_oran_sdk_msg_data_subtree7);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, nCompresionMethod,
                tvb, *plen, 1, val);
            *plen += 1;

            num_compression_method = val;
        }

        if(beam_type == ORAN_E_BEAMFORMING_TYPE_TIME)
        {
            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, maxNumberOfBeamIds,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, initialBeamId,
                tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, frequencyGranularity,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, timeGranularity,
                tvb, *plen, 1, val);
            *plen += 1;

            ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6, proto_oran_sdk,
                tvb, *plen, 1, "compresionMethod");
            oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                ett_oran_sdk_msg_data_subtree7);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, nCompresionMethod,
                tvb, *plen, 1, val);
            *plen += 1;

            num_compression_method = val;
        }

        if(beam_type == ORAN_E_BEAMFORMING_TYPE_HYBRID)
        {
            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, maxNumberOfBeamIds,
                tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, initialBeamId, tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, frequencyGranularity,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, timeGranularity,
                tvb, *plen, 1, val);
            *plen += 1;

            ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6, proto_oran_sdk,
                tvb, *plen, 1, "compresionMethod");
            oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                ett_oran_sdk_msg_data_subtree7);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc7, nCompresionMethod,
                tvb, *plen, 1, val);
            *plen += 1;

            num_compression_method = val;
        }

        for(loop_var2 = 0; loop_var2 < num_compression_method; loop_var2++)
        {
            ti8 = proto_tree_add_protocol_format(oran_sdk_msg_dsc7, proto_oran_sdk,
            tvb, *plen, 4, "compresionMethod[%d]", loop_var2);
                oran_sdk_msg_dsc8 = proto_item_add_subtree(ti8,
                ett_oran_sdk_msg_data_subtree8);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc8, iqBitwidth, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc8, compressionType,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc8, compressionFormatId,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc8, fsOffset, tvb, *plen, 1, val);
            *plen += 1;
        }

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 2, "oranDlUlCplaneWindowCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3,  dlCplaneReceiveWindowDefinition,
            tvb, *plen, 1, val);
        *plen += 1;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3,  ulCplaneReceiveWindowDefinition,
            tvb, *plen, 1, val);
        *plen += 1;

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 3, "oranTddUlDlCapability");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3,  tddUlDlConfigSupport,
            tvb, *plen, 1, val);
        *plen += 1;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc3, tddUlDlConfigUpdateLeadingTime,
            tvb, *plen, 2, val);
        *plen += 2;

   }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PNF_CONFIG_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val, tag_val = 0;

    /* no initialization as currently used in for loop only */
    guint loop_var, loop_var1, loop_var3, loop_var2;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_tree *oran_sdk_msg_dsc3 = NULL;
    proto_tree *oran_sdk_msg_dsc4 = NULL;
    proto_tree *oran_sdk_msg_dsc5 = NULL;
    proto_tree *oran_sdk_msg_dsc6 = NULL;
    proto_tree *oran_sdk_msg_dsc7 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2, *ti3, *ti4, *ti5, *ti6, *ti7;

    guint num_tlv, num_phy, num_tx_carriers, num_sampling_offset;
    guint num_endpoints, num_enteries, num_prb, num_rows, num_columns, num_bands;
    guint num_delay_bandwidth, num_compression_method, num_tdd_pattern;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk, tvb,
        *plen, 0, "ORAN_E_PNF_CONFIG_REQ");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk, tvb,
        *plen, 17, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ORAN_T_TLV");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numTlv, tvb, *plen, 2, val);
    *plen += 2;

    num_tlv = val;

    for(loop_var = 0; loop_var < num_tlv; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "tlv[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree1);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, tag, tvb, *plen, 2, val);
        *plen += 2;

        tag_val = val;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;

        if(tag_val == 19)
        {
            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 2, "digitalbeamconfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, numEntries, tvb, *plen, 2, val);
            *plen += 2;

            num_enteries = val;

            for(loop_var1 = 0; loop_var1 < num_enteries; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                    tvb, *plen, 1, "Entries[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, numRows, tvb, *plen, 1, val);
                *plen += 1;

                num_rows = val;

                for(loop_var2 = 0; loop_var2 < num_rows; loop_var2++)
                {
                    ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                        tvb, *plen, 1, "Rows[%d]", loop_var2);
                    oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                        ett_oran_sdk_msg_data_subtree5);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc5, numColumns, tvb, *plen, 1, val);
                    *plen += 1;

                    num_columns = val;

                    for(loop_var3 = 0; loop_var3 < num_columns; loop_var3++)
                    {
                        ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                            proto_oran_sdk, tvb, *plen, 4, "Columns[%d]", loop_var3);
                        oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                            ett_oran_sdk_msg_data_subtree6);

                        val = oran_tvb_get_ntohs(tvb, *plen);
                        proto_tree_add_uint(oran_sdk_msg_dsc6, digBeamValReal,
                            tvb, *plen, 2, val);
                        *plen += 2;

                        val = oran_tvb_get_ntohs(tvb, *plen);
                        proto_tree_add_uint(oran_sdk_msg_dsc6, digBeamValImag,
                            tvb, *plen, 2, val);
                        *plen += 2;
                    }
                }
            }
        }

        else
        {
            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranPhyConfigs");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, numPhy, tvb, *plen, 1, val);
            *plen += 1;

            num_phy = val;

            for(loop_var1 = 0; loop_var1 < num_phy; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                    proto_oran_sdk, tvb, *plen, 2, "phyConfig[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, phyId, tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, pnfPhyIndex, tvb, *plen, 1, val);
                *plen += 1;
            }

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2,
                proto_oran_sdk, tvb, *plen, 4, "oranInterfacesConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, maxEcpriMsgSize, tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, maxEcpriMsgSizeFh, tvb, *plen, 2, val);
            *plen += 2;

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2,
                proto_oran_sdk, tvb, *plen, 3, "oranModuleConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, scsConfigType,
                tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, ruCategory, tvb, *plen, 1, val);
            *plen += 1;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, Split7xOption, tvb, *plen, 1, val);
            *plen += 1;

            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                proto_oran_sdk, tvb, *plen, 0, "formatOfIQSampleConfig");
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                ett_oran_sdk_msg_data_subtree4);

            ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4,
                proto_oran_sdk, tvb, *plen, 0, "compressionMethodConfig");
            oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                ett_oran_sdk_msg_data_subtree5);

            ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                proto_oran_sdk, tvb, *plen, 1, "dlCompresionMethod");
            oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                ett_oran_sdk_msg_data_subtree6);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, nCompresionMethod, tvb, *plen, 1, val);
            *plen += 1;

            num_compression_method = val;

            for(loop_var1 = 0; loop_var1 < num_compression_method; loop_var1++)
            {
                ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6,
                    proto_oran_sdk, tvb, *plen, 4, "compression method[%d]", loop_var1);
                oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                    ett_oran_sdk_msg_data_subtree7);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, iqBitwidth, tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, compressionType, tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, compressionFormatId,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc7, fsOffset, tvb, *plen, 1, val);
                *plen += 1;
           }

            ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
                tvb, *plen, 1, "ulCompresionMethod");
            oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                ett_oran_sdk_msg_data_subtree6);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc6, nCompresionMethod, tvb, *plen, 1, val);
            *plen += 1;

             num_compression_method = val;

             for(loop_var1 = 0; loop_var1 < num_compression_method; loop_var1++)
             {
                 ti7 = proto_tree_add_protocol_format(oran_sdk_msg_dsc6,
                     proto_oran_sdk, tvb, *plen, 4, "compression method[%d]", loop_var1);
                 oran_sdk_msg_dsc7 = proto_item_add_subtree(ti7,
                     ett_oran_sdk_msg_data_subtree7);

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc7, iqBitwidth, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc7, compressionType, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc7, compressionFormatId, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc7, fsOffset, tvb, *plen, 1, val);
                 *plen += 1;
            }

            ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                tvb, *plen, 1, "bandConfigs");
            oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_oran_sdk_msg_data_subtree4);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc4, nBand, tvb, *plen, 1, val);
            *plen += 1;

            num_bands = val;

            for(loop_var1 = 0; loop_var1 < num_bands; loop_var1++)
            {
                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 5, "bandConfig[%d]", loop_var1);
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, bandNumber, tvb, *plen, 2, val);
                *plen += 2;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, codebookConfigurationNg,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, codebookConfigurationN1,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, codebookConfigurationN2,
                    tvb, *plen, 1, val);
                *plen += 1;
            }

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranDelayManagementConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, nScsDelayBandwidth, tvb, *plen, 1, val);
            *plen += 1;

            num_delay_bandwidth = val;

            for(loop_var1 = 0; loop_var1 < num_delay_bandwidth; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                    proto_oran_sdk, tvb, *plen, 5, "bandwidthScsDelay");
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, bandwidth, tvb, *plen, 4, val);
                *plen += 4;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, scsConfigType, tvb, *plen, 1, val);
                *plen += 1;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 16, "duDelayProfile", loop_var1);
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, t1aMaxUp, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, txMax, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ta4Max, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, rxMax, tvb, *plen, 4, val);
                *plen += 4;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4,
                    proto_oran_sdk, tvb, *plen, 16, "transportDelay", loop_var1);
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, t12Min, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, t12Max, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, t34Min, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, t34Max, tvb, *plen, 4, val);
                *plen += 4;
            }

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranTxEndPointConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, nTxEndpoints, tvb, *plen, 1, val);
            *plen += 1;

            num_endpoints = val;

            for(loop_var1 = 0; loop_var1 < num_endpoints; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                    proto_oran_sdk, tvb, *plen, 15, "lowLevelTxEndpoints[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, compresionMethodId,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, refGain, tvb, *plen, 4, val);
                *plen += 4;


                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, frameStructure,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpType, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLength, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLengthOther,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, offsetToAbsoluteFrequencyCenter,
                    tvb, *plen, 4, val);
                *plen += 4;

                ti5 = proto_tree_add_protocol_format (oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 10, "eAxcid");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, oDUPortBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, bandSectorBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ccidBitmask, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ruPortBitmask, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, eAxCId, tvb, *plen, 2, val);
                *plen += 2;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 1, "numPrbPerScs");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, nPrbPerScs, tvb, *plen, 1, val);
                *plen += 1;

                num_prb = val;

                for(loop_var2 = 0; loop_var2 < num_prb; loop_var2++)
                {
                    ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                        proto_oran_sdk, tvb, *plen, 3, "prbPerScs[%d]", loop_var2);
                    oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                        ett_oran_sdk_msg_data_subtree6);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, scs, tvb, *plen, 1, val);
                    *plen += 1;

                    val = oran_tvb_get_ntohs(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, numberOfPrb,
                        tvb, *plen, 2, val);
                    *plen += 2;
                }
            }

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranRxEndPointConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, nRxEndpoints, tvb, *plen, 1, val);
            *plen += 1;

            num_endpoints = val;

            for(loop_var1 = 0; loop_var1 < num_endpoints; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                    tvb, *plen, 12, "lowLevelRxEndpoints[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, compresionMethodId,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, frameStructure,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpType, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLength, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLengthOther,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4,
                    offsetToAbsoluteFrequencyCenter, tvb, *plen, 4, val);
                *plen += 4;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, nonTimeManagedDelayEnabled,
                    tvb, *plen, 1, val);
                *plen += 1;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4,
                    proto_oran_sdk, tvb, *plen, 10, "eAxcid");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, oDUPortBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, bandSectorBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ccidBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ruPortBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, eAxCId, tvb, *plen, 2, val);
                *plen += 2;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 1, "numPrbPerScs");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, nPrbPerScs, tvb, *plen, 1, val);
                *plen += 1;

                num_prb = val;

                for(loop_var2 = 0; loop_var2 < num_prb; loop_var2++)
                {
                    ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                        proto_oran_sdk, tvb, *plen, 3, "prbPerScs[%d]", loop_var2);
                    oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                        ett_oran_sdk_msg_data_subtree6);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, scs, tvb, *plen, 1, val);
                    *plen += 1;

                    val = oran_tvb_get_ntohs(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, numberOfPrb, tvb, *plen, 2, val);
                    *plen += 2;
                }

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 1, "ulFftSamplingOffsets");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, nUlFFTSamplingOffset,
                    tvb, *plen, 1, val);
                *plen += 1;

                num_sampling_offset = val;

                for(loop_var2 = 0; loop_var2 < num_sampling_offset; loop_var2++)
                {
                    ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
                        tvb, *plen, 3, "ulFftSamplingOffset[%d]", loop_var2);
                    oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                        ett_oran_sdk_msg_data_subtree6);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, scs, tvb, *plen, 1, val);
                    *plen += 1;

                    val = oran_tvb_get_ntohs(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, ulFFTSamplingOffset,
                        tvb, *plen, 2, val);
                    *plen += 2;
                }
            }

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranTxCarrierConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, nTxCarrier, tvb, *plen, 1, val);
            *plen += 1;

            num_tx_carriers =val;

            for(loop_var1 = 0; loop_var1 < num_tx_carriers; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                    tvb, *plen, 26, "txArrayCarriers[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, carrierId, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, absoluteFrequencyCenter,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, centerOfChannelBandwidth,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, channelBandwidth,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, duplexScheme, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, bandNumber, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, gain, tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, downlinkRadioFrameOffset,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, downlinkSfnOffset,
                    tvb, *plen, 2, val);
                *plen += 2;
            }

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranRxCarrierConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, nRxCarrier, tvb, *plen, 1, val);
            *plen += 1;

            num_tx_carriers = val;

            for(loop_var1 = 0; loop_var1 < num_tx_carriers; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                    proto_oran_sdk, tvb, *plen, 30, "rxArrayCarriers[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, carrierId, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, absoluteFrequencyCenter,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, centerOfChannelBandwidth,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, channelBandwidth,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, duplexScheme, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, bandNumber, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, downlinkRadioFrameOffset,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, downlinkSfnOffset,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, gainCorrection,
                    tvb, *plen, 4, val);
                *plen += 4;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, nTaOffset,
                    tvb, *plen, 4, val);
                *plen += 4;
            }

            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 4, "oranTddUlDlConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, tddUlDlConfigInd, tvb, *plen, 1, val);
            *plen += 1;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, targetSfn, tvb, *plen, 2, val);
            *plen += 2;

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, numTddUlDlPatterns, tvb, *plen, 1, val);
            *plen += 1;

            num_tdd_pattern = val;

            for(loop_var1 = 0; loop_var1 < num_tdd_pattern; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                    proto_oran_sdk, tvb, *plen, 5, "tddUlDlPattern[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, transmissionPeriodicity,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, numDlSlots, tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, numDlSymbols, tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, numUlSlots, tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, numUlSymbols, tvb, *plen, 1, val);
                *plen += 1;

            }
        }
    }
}

void dissect_ORAN_E_PNF_CONFIG_RSP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CONFIG_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PNF_START_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CAPABILITY_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }
    return;
}

void dissect_ORAN_E_PNF_START_RSP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_START_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PNF_STOP_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CAPABILITY_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    return;
}

void dissect_ORAN_E_PNF_STOP_RSP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CAPABILITY_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PHY_CAPABILITY_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PHY_CAPABILITY_REQ");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    return;
}

void dissect_ORAN_E_PHY_CAPABILITY_RSP(tvbuff_t *tvb, packet_info *
    pinfo, proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_tree *oran_sdk_msg_dsc3 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    guint num_phy;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PHY_CAPABILITY_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1,
        ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PHY_CONFIG_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var, loop_var1, loop_var2;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_tree *oran_sdk_msg_dsc3 = NULL;
    proto_tree *oran_sdk_msg_dsc4 = NULL;
    proto_tree *oran_sdk_msg_dsc5 = NULL;
    proto_tree *oran_sdk_msg_dsc6 = NULL;

    proto_item *param;
    proto_item *ti1, *ti2, *ti3, *ti4, *ti5, *ti6;

    guint num_phy, num_tlv, tag_val, num_compression_method, num_endpoints, num_prb;
    guint num_sampling_offset;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PHY_CONFIG_REQ");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk, tvb,
        *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ORAN_T_TLV");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numTlv, tvb, *plen, 2, val);
    *plen += 2;

    num_tlv = val;

    for(loop_var = 0; loop_var < num_tlv; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "tlv[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, tag, tvb, *plen, 2, val);
        *plen += 2;

        tag_val = val;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;

        if(tag_val == ORAN_E_PHY_INTERFACE_CONFIG_TAG)
        {
            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 4, "oranInterfacesConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, maxEcpriMsgSize, tvb, *plen, 2, val);
            *plen += 2;

            val = oran_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, maxEcpriMsgSizeFh, tvb, *plen, 2, val);
            *plen += 2;
        }

        else if(tag_val == ORAN_E_PHY_IQ_SAMPLE_CONFIG_TAG)
        {
             ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2,
                 proto_oran_sdk, tvb, *plen, 0, "formatOfIQSampleConfig");
             oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                 ett_oran_sdk_msg_data_subtree3);

             ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                 proto_oran_sdk, tvb, *plen, 0, "compressionMethodConfig");
             oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                 ett_oran_sdk_msg_data_subtree4);

             ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4,
                 proto_oran_sdk, tvb, *plen, 1, "dlCompresionMethod");
             oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                 ett_oran_sdk_msg_data_subtree5);

             val = tvb_get_guint8(tvb, *plen);
             proto_tree_add_uint(oran_sdk_msg_dsc5, nCompresionMethod, tvb, *plen, 1, val);
             *plen += 1;

             num_compression_method = val;

             for(loop_var1 = 0; loop_var1 < num_compression_method; loop_var1++)
             {
                 ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                     proto_oran_sdk, tvb, *plen, 4, "compression method[%d]", loop_var1);
                 oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                     ett_oran_sdk_msg_data_subtree6);

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, iqBitwidth, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, compressionType, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, compressionFormatId,
                     tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, fsOffset, tvb, *plen, 1, val);
                 *plen += 1;
             }

             ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                 tvb, *plen, 1, "ulCompresionMethod");
             oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                 ett_oran_sdk_msg_data_subtree5);

             val = tvb_get_guint8(tvb, *plen);
             proto_tree_add_uint(oran_sdk_msg_dsc5, nCompresionMethod, tvb, *plen, 1, val);
             *plen += 1;

             num_compression_method = val;

             for(loop_var1 = 0; loop_var1 < num_compression_method; loop_var1++)
             {
                 ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                     proto_oran_sdk, tvb, *plen, 4, "compression method[%d]", loop_var1);
                 oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                     ett_oran_sdk_msg_data_subtree6);

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, iqBitwidth, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, compressionType, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, compressionFormatId, tvb, *plen, 1, val);
                 *plen += 1;

                 val = tvb_get_guint8(tvb, *plen);
                 proto_tree_add_uint(oran_sdk_msg_dsc6, fsOffset, tvb, *plen, 1, val);
                 *plen += 1;
             }
        }

        else if(tag_val == ORAN_E_PHY_TX_ENDPOINT_CONFIG_TAG)
        {
            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranTxEndPointConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, nTxEndpoints, tvb, *plen, 1, val);
            *plen += 1;

            num_endpoints = val;

            for(loop_var1 = 0; loop_var1 < num_endpoints; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3,
                    proto_oran_sdk, tvb, *plen, 15, "lowLevelTxEndpoints[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, compresionMethodId,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, refGain, tvb, *plen, 4, val);
                *plen += 4;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, frameStructure,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpType, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLength, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLengthOther,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, offsetToAbsoluteFrequencyCenter,
                    tvb, *plen, 4, val);
                *plen += 4;

                ti5 = proto_tree_add_protocol_format (oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 10, "eAxcid");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, oDUPortBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, bandSectorBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ccidBitmask, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ruPortBitmask, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, eAxCId, tvb, *plen, 2, val);
                *plen += 2;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 1, "numPrbPerScs");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, nPrbPerScs, tvb, *plen, 1, val);
                *plen += 1;

                num_prb = val;

                for(loop_var2 = 0; loop_var2 < num_prb; loop_var2++)
                {
                    ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                        proto_oran_sdk, tvb, *plen, 3, "prbPerScs[%d]", loop_var2);
                    oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                        ett_oran_sdk_msg_data_subtree6);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, scs, tvb, *plen, 1, val);
                    *plen += 1;

                    val = oran_tvb_get_ntohs(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, numberOfPrb,
                        tvb, *plen, 2, val);
                    *plen += 2;
                }
            }
        }

        else if(tag_val == ORAN_E_PHY_RX_ENDPOINT_CONFIG_TAG)
        {
            ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
                tvb, *plen, 1, "oranRxEndPointConfig");
            oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
                ett_oran_sdk_msg_data_subtree3);

            val = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(oran_sdk_msg_dsc3, nRxEndpoints, tvb, *plen, 1, val);
            *plen += 1;

            num_endpoints = val;

            for(loop_var1 = 0; loop_var1 < num_endpoints; loop_var1++)
            {
                ti4 = proto_tree_add_protocol_format(oran_sdk_msg_dsc3, proto_oran_sdk,
                    tvb, *plen, 12, "lowLevelRxEndpoints[%d]", loop_var1);
                oran_sdk_msg_dsc4 = proto_item_add_subtree(ti4,
                    ett_oran_sdk_msg_data_subtree4);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, compresionMethodId,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, frameStructure,
                    tvb, *plen, 1, val);
                *plen += 1;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpType, tvb, *plen, 1, val);
                *plen += 1;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLength, tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, cpLengthOther,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohl(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4,
                    offsetToAbsoluteFrequencyCenter, tvb, *plen, 4, val);
                *plen += 4;

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc4, nonTimeManagedDelayEnabled,
                    tvb, *plen, 1, val);
                *plen += 1;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4,
                    proto_oran_sdk, tvb, *plen, 10, "eAxcid");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, oDUPortBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, bandSectorBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ccidBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, ruPortBitmask,
                    tvb, *plen, 2, val);
                *plen += 2;

                val = oran_tvb_get_ntohs(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, eAxCId, tvb, *plen, 2, val);
                *plen += 2;

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 1, "numPrbPerScs");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, nPrbPerScs, tvb, *plen, 1, val);
                *plen += 1;

                num_prb = val;

                for(loop_var2 = 0; loop_var2 < num_prb; loop_var2++)
                {
                    ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5,
                        proto_oran_sdk, tvb, *plen, 3, "prbPerScs[%d]", loop_var2);
                    oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                        ett_oran_sdk_msg_data_subtree6);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, scs, tvb, *plen, 1, val);
                    *plen += 1;

                    val = oran_tvb_get_ntohs(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, numberOfPrb, tvb, *plen, 2, val);
                    *plen += 2;
                }

                ti5 = proto_tree_add_protocol_format(oran_sdk_msg_dsc4, proto_oran_sdk,
                    tvb, *plen, 1, "ulFftSamplingOffsets");
                oran_sdk_msg_dsc5 = proto_item_add_subtree(ti5,
                    ett_oran_sdk_msg_data_subtree5);

                val = tvb_get_guint8(tvb, *plen);
                proto_tree_add_uint(oran_sdk_msg_dsc5, nUlFFTSamplingOffset,
                    tvb, *plen, 1, val);
                *plen += 1;

                num_sampling_offset = val;

                for(loop_var2 = 0; loop_var2 < num_sampling_offset; loop_var2++)
                {
                    ti6 = proto_tree_add_protocol_format(oran_sdk_msg_dsc5, proto_oran_sdk,
                        tvb, *plen, 3, "ulFftSamplingOffset[%d]", loop_var2);
                    oran_sdk_msg_dsc6 = proto_item_add_subtree(ti6,
                        ett_oran_sdk_msg_data_subtree6);

                    val = tvb_get_guint8(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, scs, tvb, *plen, 1, val);
                    *plen += 1;

                    val = oran_tvb_get_ntohs(tvb, *plen);
                    proto_tree_add_uint(oran_sdk_msg_dsc6, ulFFTSamplingOffset,
                        tvb, *plen, 2, val);
                    *plen += 2;
                }
            }
        }
    }

    return;
}

void dissect_ORAN_E_PHY_CONFIG_RSP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk, tvb,
        *plen, 0, "ORAN_E_PHY_CONFIG_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk, tvb,
            *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk, tvb,
        *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PHY_START_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PHY_START_REQ");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    return;
}

void dissect_ORAN_E_PHY_START_RSP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

   oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PHY_START_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PHY_STOP_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CAPABILITY_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    return;
}

void dissect_ORAN_E_PHY_STOP_RSP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    guint num_phy = 0;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PNF_CAPABILITY_RSP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");

    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void dissect_ORAN_E_PHY_GET_STATS_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    guint num_tlv, num_phy;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PHY_GET_STATS_REQ");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");

    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ORAN_T_TLV");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numTlv, tvb, *plen, 2, val);
    *plen += 2;

    num_tlv = val;

    for(loop_var = 0; loop_var < num_tlv; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "tlv[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, tag, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;

        val = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, resetRequest, tvb, *plen, 1, val);
        *plen += 1;

       val = oran_tvb_get_ntohs(tvb, *plen);
       proto_tree_add_uint(oran_sdk_msg_dsc2, eAxCId, tvb, *plen, 2, val);
       *plen += 2;

       val = oran_tvb_get_ntohs(tvb, *plen);
       proto_tree_add_uint(oran_sdk_msg_dsc2, scheduledSfn, tvb, *plen, 2, val);
       *plen += 2;

       val = oran_tvb_get_ntohs(tvb, *plen);
       proto_tree_add_uint(oran_sdk_msg_dsc2, scheduledSlot, tvb, *plen, 2, val);
       *plen += 2;
    }

    return;
}

void dissect_ORAN_E_PHY_GET_STATS_RESP(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 val;
    guint64 counters_val = 0;

    /* no initialization as currently used in for loop only */
    guint loop_var;

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_tree *oran_sdk_msg_dsc3 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2, *ti3;

    guint num_tlv, num_phy;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "ORAN_E_PHY_GET_STATS_RESP");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 13, "msgHdr");

    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, msgId, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, length, tvb, *plen, 2, val);
    *plen += 2;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, segmentNum, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceNum, tvb, *plen, 2, val);
    *plen += 2;

    val = oran_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, timestamp, tvb, *plen, 4, val);
    *plen += 4;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numPhy, tvb, *plen, 1, val);
    *plen += 1;

    num_phy = val;

    for(loop_var = 0; loop_var < num_phy; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "phyInstance[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, phyId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;
    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ORAN_T_TLV");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, numTlv, tvb, *plen, 2, val);
    *plen += 2;

    num_tlv = val;

    for(loop_var = 0; loop_var < num_tlv; loop_var++)
    {
        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
            tvb, *plen, 4, "tlv[%d]", loop_var);
        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
            ett_oran_sdk_msg_data_subtree2);

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, tag, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, length, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, eAxCId, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, scheduledSfn, tvb, *plen, 2, val);
        *plen += 2;

        val = oran_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(oran_sdk_msg_dsc2, scheduledSlot, tvb, *plen, 2, val);
        *plen += 2;

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 48, "CPLANE_STATS");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
            ett_oran_sdk_msg_data_subtree3);

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxOnTime, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxEarly, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxLate, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxPktDuplicate, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, totalMsgRcvd, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, dropDueToAnyOtherReason,
            tvb, *plen, 8, counters_val);
        *plen += 8;

        ti3 = proto_tree_add_protocol_format(oran_sdk_msg_dsc2, proto_oran_sdk,
            tvb, *plen, 56, "UPLANE_STATS");
        oran_sdk_msg_dsc3 = proto_item_add_subtree(ti3,
            ett_oran_sdk_msg_data_subtree3);

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxOnTime, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxEarly, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxLate, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, rxPktDuplicate, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, totalMsgRcvd, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, uplaneButNoCplane, tvb, *plen, 8, counters_val);
        *plen += 8;

        counters_val = oran_tvb_get_ntoh64(tvb, *plen);
        proto_tree_add_uint64(oran_sdk_msg_dsc3, dropDueToAnyOtherReason,
            tvb, *plen, 8, counters_val);
        *plen += 8;

    }

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "ErrorCode");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = oran_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, errorCode, tvb, *plen, 2, val);
    *plen += 2;

    return;
}

void DecimalToBinaryIqsamples(guint64 decimal_num)
{
    guint left = 0, temp_ptr = 0;

    iq_sample_bin_ptr += BIT_SIZE;
    temp_ptr = iq_sample_bin_ptr ;

    while(decimal_num != 0)
    {
        left = decimal_num & 1;
        iqsample_binary_array[temp_ptr-1] = left;
        temp_ptr--;
        decimal_num = decimal_num >> 1;
    }
    return;
}


void DecimalToBinary(guint64 decimal_num, guint message_type)
{
    guint left = 0, var2 = 0, array_ptr;

    if(message_type == C_PLANE_MESSAGE_DATA)
    {
        var2 = BIT_SIZE*current_headersize_c;
    }

    else if(message_type == C_EXTENSION_DATA)
    {
        var2 = BIT_SIZE*C_EXTENSION_SIZE;
    }

    else if(message_type == C_SECTION_TYPE_1)
    {
        var2 = BIT_SIZE*C_SECTIONTYPE1_SIZE;
    }

    else if(message_type == C_SECTION_TYPE_0_3)
    {
        var2 = BIT_SIZE*C_SECTIONTYPE03_SIZE;
    }

    else if(message_type == U_PLANE_HEADER_DATA)
    {
        var2 = BIT_SIZE*current_headersize_u;
    }

    for(array_ptr = 0; array_ptr < BINARY_ARRAY_SIZE; array_ptr++)
    {
        binary_array[array_ptr] = 0;
    }

    while(decimal_num != 0)
    {
        left = decimal_num & 1;
        binary_array[var2-1] = left;
        var2--;
        decimal_num = decimal_num >> 1;
    }

    return;
}

void Disection(guint message_type)
{
    if (message_type == C_PLANE_MESSAGE_DATA)
    {
        guint var3 = 0;
        while(var3 < BIT_SIZE*current_headersize_c)
        {
            guint32 decimal_num = 0;
            guint byte_length = headerfields_array_c[headerfields_ptr_c];
            guint position = var3 + byte_length;
            guint var5 = 0;
            guint base = 1;

            while(var5 < byte_length)
            {
                decimal_num += (guint32) binary_array[position-1] * base;
                base = base * BINARY_BASE;
                var5++;
                var3++;
                position--;
            }

            if(headerfields_ptr_c < HDR_FIELD_SIZE_C - 1)
            {
                headerfields_ptr_c++;
            }
            else
            {
                headerfields_ptr_c = 18;
            }

            output_array_C[output_array_ptr_c] = decimal_num;

            if(output_array_ptr_c <= OUTPUT_ARRAY_SIZE)
            {
                output_array_ptr_c++;
            }

        }
    }

    else if (message_type == U_PLANE_HEADER_DATA)
    {
        guint var3 = 0;
        while(var3 < BIT_SIZE*current_headersize_u)
        {
            guint32 decimal_num = 0;
            guint32 byte_length = headerfields_array_u[headerfields_ptr_u];
            guint position = var3 + byte_length;
            guint var5 = 0, base = 1;

            while(var5 < byte_length)
            {
                decimal_num += (guint32) binary_array[position-1] * base;
                base = base * BINARY_BASE;
                var5++;
                var3++;
                position--;
            }

            /* -2 used to dissect only upto header fields */
            if(headerfields_ptr_u < HDR_FIELD_SIZE_U - 2)
            {
                headerfields_ptr_u++;
            }

            output_array_u[output_array_ptr_u] = decimal_num;

            if(output_array_ptr_u <= OUTPUT_ARRAY_SIZE)
            {
                output_array_ptr_u++;
            }
        }

    }

    else if (message_type == IQ_SAMPLE_DATA)
    {
        guint var3 = 0;
        while(var3 < BIT_SIZE * current_headersize_u)
        {
            guint32 decimal_num = 0;
            guint32 byte_length = headerfields_array_u[21];
            guint position = var3 + byte_length;
            guint var5 = 0, base = 1;

            while(var5 < byte_length)
            {
                decimal_num += (guint32) iqsample_binary_array [position-1] * base;
                base = base * BINARY_BASE;
                var5++;
                var3++;
                position--;
            }
            output_array_u[output_array_ptr_u] = decimal_num;

            if(output_array_ptr_u <= OUTPUT_ARRAY_SIZE)
            {
                output_array_ptr_u++;
            }

        }
    }

    else if(message_type == C_EXTENSION_DATA)
    {
        guint var3 = 0;
        output_ptr = 0;
        extension_ptr = 0;

        while(var3 < BIT_SIZE*2)
        {
            guint32 decimal_num = 0;
            guint byte_length = extension_fields[extension_ptr];
            guint position = var3 + byte_length;
            guint var5 = 0;
            guint base = 1;

            while(var5 < byte_length)
            {
                decimal_num += (guint32) binary_array[position-1] * base;
                base = base * BINARY_BASE;
                var5++;
                var3++;
                position--;
            }

            if(extension_ptr < 2)
            {
                extension_ptr++;
            }

            extension_output[output_ptr] = decimal_num;

            if(output_ptr < 2)
            {
                output_ptr++;
            }
        }
    }

    else if(message_type == C_SECTION_TYPE_1)
    {
        guint var3 = 0, fields_ptr = 0, ans_ptr = 0;

        while(var3 < BIT_SIZE*2)
        {
            guint32 decimal_num = 0;
            guint byte_length = header_fields_type1[fields_ptr];
            guint position = var3 + byte_length, var5 = 0, base = 1;

            while(var5 < byte_length)
            {
                decimal_num += (guint32) binary_array[position-1] * base;
                base = base * BINARY_BASE;
                var5++;
                var3++;
                position--;
            }

            if(fields_ptr == 0)
            {
                fields_ptr++;
            }
            else
            {
                fields_ptr = 0;
            }

            field_type1_output[ans_ptr] = decimal_num;

            if(ans_ptr == 0)
            {
                ans_ptr++;
            }
        }
    }

    else if(message_type == C_SECTION_TYPE_0_3)
    {
        guint var3 = 0, fields_ptr = 0, ans_ptr = 0;

        while(var3 < BIT_SIZE*2)
        {
            guint32 decimal_num = 0;
            guint byte_length = header_fields_type03[fields_ptr];
            guint position = var3 + byte_length;
            guint var5 = 0;
            guint base = 1;

            while(var5 < byte_length)
            {
                decimal_num += (guint32) binary_array[position-1] * base;
                base = base * BINARY_BASE;
                var5++;
                var3++;
                position--;
            }

            if(fields_ptr < 3)
            {
                fields_ptr++;
            }
            else
            {
                fields_ptr = 0;
            }

            field_type03_output[ans_ptr] = decimal_num;

            if(ans_ptr < 3)
            {
                ans_ptr++;
            }
        }
    }

    return;
}

guint64 HexaToDecimal(char broken_num[DISECTION_NUM_SIZE])
{
    guint64 decimal_num = 0, base = 1;
    guint decimal_length = strlen(broken_num), i;

    for(i = decimal_length; i > 0; i--)
    {
        if(broken_num[i-1] >= '0' && broken_num[i-1] <= '9' )
        {
            decimal_num += (guint64) (broken_num[i-1] - 48) * base;
            base = base * HEX_BASE;
        }
        else if(broken_num[i-1] >= 'a' && broken_num[i-1] <= 'f')
        {
            decimal_num += (guint64) ( broken_num[i-1] - 97 + 10) * base ;
            base = base * HEX_BASE;
        }
     }

    return decimal_num;
}

void dissect_Ecpri_C_Plane(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 headersizes_array[3] = {8, 6, 8}, headersize_ptr = 0, inputnum_ptr = 0;
    char temp_num[2], input_num[INPUT_ARRAY_SIZE];

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *paramtree1;
    proto_item *ti1, *ti2;

    guint efcheck = 25, section_type = 0, dump_bytes = 0, dump_count = 0, val = 0;
    guint temp_ptr = 0;
    guint display_ptr = 0, count = 0, val_range = 28;
    guint32 len = 0, check = 0, i = 0, g = 0, j = 0, k = 0, l = 0, b = 0;
    guint32 loop_var = 0;
    guint64 decimal_num = 0;

    //Initializing global variables for new msg.
    headerfields_ptr_c = 0, output_array_ptr_c = 0, current_headersize_c = 0, num_sections_c = 0;
    output_ptr = 0, dump_ptr = 0, extension_ptr = 0, ef_present = 0;

    current_headersize_c = headersizes_array[headersize_ptr];

    len = *plen;

    val = tvb_get_guint8(tvb, *plen);
    *plen += 1;

    itoa(val, temp_num, 16);

    input_num[temp_ptr] = temp_num[0];
    temp_ptr++;

    input_num[temp_ptr] = temp_num[1];
    temp_ptr++;

    while(temp_ptr < val_range)
    {
        val = tvb_get_guint8(tvb, *plen);
        *plen += 1;

        itoa(val, temp_num, 16);

        if(strlen(temp_num) == 1)
        {
            input_num[temp_ptr] = '0';
            temp_ptr++;

            input_num[temp_ptr] = temp_num[0];
            temp_ptr++;
        }

        else
        {
            input_num[temp_ptr] = temp_num[0];
            temp_ptr++;

            input_num[temp_ptr] = temp_num[1];
            temp_ptr++;
        }
    }

    while(headersize_ptr < 2 || num_sections_c > 0)
    {
        char broken_num[100];

        for(g = 0; g < 100; g++)
            broken_num[g] = '\0';

        for(i = 0; i < 2 * current_headersize_c; i++)
        {
            broken_num[i] = input_num[inputnum_ptr];
            inputnum_ptr++;
        }

        //Hexa to Decimal
        decimal_num = HexaToDecimal(broken_num);

        //Decimal to Binary
        DecimalToBinary(decimal_num, C_PLANE_MESSAGE_DATA);

        //Disected according to field size
        Disection(C_PLANE_MESSAGE_DATA);

        if (headersize_ptr == 1 )
        {
            num_sections_c = output_array_C[16];
            section_type = output_array_C[17];

            display_ptr = output_array_C[16];
            val_range += (16 * output_array_C[16]);

            if(section_type == 1)
            {
                val_range += C_SECTION_TYPE_1 * 2;
            }

            else if(section_type == 0 || section_type == 3)
            {
                val_range += C_SECTION_TYPE_0_3 * 2;
            }

            while(temp_ptr < val_range)
            {
                val = tvb_get_guint8(tvb, *plen);
                *plen += 1;

            itoa(val, temp_num, 16);

            if(strlen(temp_num) == 1)
            {
                input_num[temp_ptr] = '0';
                temp_ptr++;

                input_num[temp_ptr] = temp_num[0];
                temp_ptr++;
            }

            else
            {
                input_num[temp_ptr] = temp_num[0];
                temp_ptr++;

                input_num[temp_ptr] = temp_num[1];
                temp_ptr++;
            }
            }

            //According to Section Type
            if(section_type == 1)
            {
                char broken_num[100];

                for(g = 0 ; g < 100 ; g++)
                    broken_num[g] = '\0';

                for(i = 0; i < 2 * C_SECTIONTYPE1_SIZE; i++)
                {
                    broken_num[i] = input_num[inputnum_ptr];
                    inputnum_ptr++;
                }

                //Hexa to Decimal
                decimal_num = HexaToDecimal(broken_num);

                //Decimal to Binary
                DecimalToBinary(decimal_num, C_SECTION_TYPE_1);

                //Disected according to field size
                Disection(C_SECTION_TYPE_1);
            }

            else if(section_type == 0 || section_type == 3)
            {
                char broken_num[100];

                for(g = 0 ; g < 16 ; g++)
                    broken_num[g] = '\0';

                for(i = 0; i < 2 * C_SECTIONTYPE03_SIZE; i++)
                {
                    broken_num[i] = input_num[inputnum_ptr];
                    inputnum_ptr++;
                }

                //Hexa to Decimal
                decimal_num = HexaToDecimal(broken_num);

                //Decimal to Binary
                DecimalToBinary(decimal_num, C_SECTION_TYPE_0_3);

                //Disected according to field size
                Disection(C_SECTION_TYPE_0_3);
            }
        }

        if( headersize_ptr >= 2)
        {
            ef_present = output_array_C[efcheck];
            num_sections_c--;

            if(ef_present)
            {
                val_range += 4;

                while(temp_ptr < val_range)
                {
                    val = tvb_get_guint8(tvb, *plen);
                    *plen += 1;

                    itoa(val, temp_num, 16);

                    if(strlen(temp_num) == 1)
                    {
                        input_num[temp_ptr] = '0';
                        temp_ptr++;

                        input_num[temp_ptr] = temp_num[0];
                        temp_ptr++;
                    }

                    else
                    {
                        input_num[temp_ptr] = temp_num[0];
                        temp_ptr++;

                        input_num[temp_ptr] = temp_num[1];
                        temp_ptr++;
                    }
                }
            }
        }

        if(headersize_ptr > 1)
        {
            headersize_ptr = 2;
            efcheck = efcheck + 9;
        }
        else
        {
            headersize_ptr++;
        }

        current_headersize_c = headersizes_array[headersize_ptr];

        while(ef_present)
        {
            char dump_string[20];
            extension_ptr = 0;

            for(g = 0; g < 20 ; g++)
                broken_num[g] = '\0';

            for(i = 0; i < 4; i++)
            {
                broken_num[i] = input_num[inputnum_ptr];
                inputnum_ptr++;
            }

            //Hexa to Decimal
            decimal_num = HexaToDecimal(broken_num);

            //Decimal to Binary
            DecimalToBinary(decimal_num, C_EXTENSION_DATA);

            //Disected according to field size
            Disection(C_EXTENSION_DATA);

            val_range += ((extension_output[2]* 4) - 2) * READ_SIZE;

            //read extra data
            while(temp_ptr < val_range)
            {
                val = tvb_get_guint8(tvb, *plen);
                *plen += 1;

                itoa(val, temp_num, 16);

                if(strlen(temp_num) == 1)
                {
                    input_num[temp_ptr] = '0';
                    temp_ptr++;

                    input_num[temp_ptr] = temp_num[0];
                    temp_ptr++;
                }

                else
                {
                    input_num[temp_ptr] = temp_num[0];
                    temp_ptr++;

                    input_num[temp_ptr] = temp_num[1];
                    temp_ptr++;
                }
            }

            dump_bytes = (extension_output[2] * 4) - 2 ;

            for(g = 0; g < 20; g++)
                dump_string[g] = '\0';

            for(b = 0; b < 2 * dump_bytes; b++)
            {
                dump_string[b] = input_num[inputnum_ptr];
                inputnum_ptr++;
            }

            dump_array[dump_ptr] = (guint32)HexaToDecimal(dump_string);
            dump_ptr++;

            ef_present = extension_output[0];

            if(ef_present)
            {
                val_range += 4;

                while(temp_ptr < val_range)
                {
                    val = tvb_get_guint8(tvb, *plen);
                    *plen += 1;

                    itoa(val, temp_num, 16);

                    if(strlen(temp_num) == 1)
                    {
                        input_num[temp_ptr] = '0';
                        temp_ptr++;

                        input_num[temp_ptr] = temp_num[0];
                        temp_ptr++;
                    }
                    else
                    {
                        input_num[temp_ptr] = temp_num[0];
                        temp_ptr++;

                        input_num[temp_ptr] = temp_num[1];
                        temp_ptr++;
                    }
                }
            }
        }
    }

    *plen = len;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    paramtree1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "C plane");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 8, "TransportHeader");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriVersion,
        tvb, *plen, 1, output_array_C[0]);
    proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriReserved,
        tvb, *plen, 1, output_array_C[1]);
    proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriConcatenation,
        tvb, *plen, 1, output_array_C[2]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriMessage,
        tvb, *plen, 1, output_array_C[3]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriPayload,
        tvb, *plen, 2, output_array_C[4]);
    *plen += 2;

    proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriRtPcid,
        tvb, *plen, 2, output_array_C[5]);
    *plen += 2;

    proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceid,
        tvb, *plen, 1, output_array_C[6]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, e_bit,
        tvb, *plen, 1, output_array_C[7]);
    proto_tree_add_uint(oran_sdk_msg_dsc1, subSequenceid,
        tvb, *plen, 1, output_array_C[8]);
    *plen += 1;

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 6, "CommonHeader");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    proto_tree_add_uint(oran_sdk_msg_dsc1, dataDirection,
        tvb, *plen, 1, output_array_C[9]);
    proto_tree_add_uint(oran_sdk_msg_dsc1, payloadVersion,
        tvb, *plen, 1, output_array_C[10]);
    proto_tree_add_uint(oran_sdk_msg_dsc1, filterIndex,
        tvb, *plen, 1, output_array_C[11]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, frameId,
        tvb, *plen, 1, output_array_C[12]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, subframeId,
        tvb, *plen, 1, output_array_C[13]);

    proto_tree_add_uint(oran_sdk_msg_dsc1, slotID,
        tvb, *plen, 1, output_array_C[14]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, startSymbolid,
        tvb, *plen, 1, output_array_C[15]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, numberOfsections,
        tvb, *plen, 1, output_array_C[16]);
    *plen += 1;

    proto_tree_add_uint(oran_sdk_msg_dsc1, sectionType,
        tvb, *plen, 1, output_array_C[17]);
    *plen += 1;

    if(section_type == 1)
    {
        ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
            tvb, *plen, 2, "SupplmentaryHeader");
        oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

        proto_tree_add_uint(oran_sdk_msg_dsc1, udCompHdr,
            tvb, *plen, 1, field_type1_output[0]);
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, reserved,
            tvb, *plen, 1, field_type1_output[1]);
        *plen += 1;
    }

    else if(section_type == 0)
    {
        ti1=proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
            tvb, *plen, 6, "SupplmentaryHeader");
        oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

        proto_tree_add_uint(oran_sdk_msg_dsc1, timeOffset,
            tvb, *plen, 2, field_type03_output[0]);
        *plen += 2;

        proto_tree_add_uint(oran_sdk_msg_dsc1, frameStructure,
            tvb, *plen, 1, field_type03_output[1]);
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, cpLength,
            tvb, *plen, 2, field_type03_output[2]);
        *plen += 2;

        proto_tree_add_uint(oran_sdk_msg_dsc1, reserved,
            tvb, *plen, 1, field_type03_output[3]);
        *plen += 1;
    }

    else if(section_type == 3)
    {
        ti1 = proto_tree_add_protocol_format
            (oran_sdk_msg_dsc, proto_oran_sdk, tvb, *plen, 6, "SupplmentaryHeader");
        oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

        proto_tree_add_uint(oran_sdk_msg_dsc1, timeOffset,
            tvb, *plen, 2, field_type03_output[0]);
        *plen += 2;

        proto_tree_add_uint(oran_sdk_msg_dsc1, frameStructure,
            tvb, *plen, 1, field_type03_output[1]);
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, cpLength,
            tvb, *plen, 2, field_type03_output[2]);
        *plen += 2;

        proto_tree_add_uint(oran_sdk_msg_dsc1, udCompHdr,
            tvb, *plen, 1, field_type03_output[3]);
        *plen += 1;
    }

    count = 18;
    loop_var = 0;

    while(display_ptr)
    {
        ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
            tvb, *plen, 8, "SectionHeader[%d]", loop_var);
        oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

        proto_tree_add_uint(oran_sdk_msg_dsc1, sectionID,
            tvb, *plen, 2, output_array_C[count]);
        count++;
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, rb,
            tvb, *plen, 1, output_array_C[count]);
        count++;
        proto_tree_add_uint(oran_sdk_msg_dsc1, symInc,
            tvb, *plen, 1, output_array_C[count]);
        count++;
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, startPrbc,
            tvb, *plen, 2, output_array_C[count]);
        count++;
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, numPrbc,
            tvb, *plen, 1, output_array_C[count]);
        count++;
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, reMask,
            tvb, *plen, 2, output_array_C[count]);
        count++;
        *plen += 1;
        proto_tree_add_uint(oran_sdk_msg_dsc1, numSymbol,
            tvb, *plen, 1, output_array_C[count]);
        count++;
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, ef,
            tvb, *plen, 1, output_array_C[count]);
        check = output_array_C[count];
        count++;
        proto_tree_add_uint(oran_sdk_msg_dsc1, beamId,
            tvb, *plen, 2, output_array_C[count]);
        count++;

        *plen += 2;

        display_ptr--;
        loop_var++;

        if(check)
        {
            ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
                tvb, *plen, 5, "Extension");
            oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_oran_sdk_msg_data_subtree2);

            proto_tree_add_uint(oran_sdk_msg_dsc2, ef,
                tvb, *plen, 1, extension_output[0]);
            check = extension_output[0];
            proto_tree_add_uint(oran_sdk_msg_dsc2, extType,
                tvb, *plen, 1, extension_output[1]);
            proto_tree_add_uint(oran_sdk_msg_dsc2, extLen,
                tvb, *plen, 1, extension_output[2]);
            *plen += 1;

            proto_tree_add_uint(oran_sdk_msg_dsc2, dump_value,
                tvb, *plen, 4, dump_array[dump_count]);
            *plen += 4;

            dump_count++;
        }
    }

    return;
}

void dissect_Ecpri_U_Plane(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    guint32 headersizes_array[4] = {8, 4, 4, 1};

    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_tree *oran_sdk_msg_dsc2 = NULL;
    proto_item *param;
    proto_item *ti1, *ti2;

    char temp_num[2];
    char input_num[INPUT_ARRAY_SIZE];

    /* no initialization as currently used in for loop only */
    guint loop_var, loop_var1, loop_var2;

    guint numPrbu_value = 0;
    guint32 val = 0;
    guint num_prb = 0;
    guint concat_bit = 1;
    guint display_ptr = 0;
    guint comp_present = 1;

    /*
     * Loop to check if concatenated packets are present
     * If packets are concatenated one after the other, we keep dissecting
     */
    while(concat_bit)
    {
        guint64 decimal_num = 0;
        guint len = 0;
        guint headersize_ptr = 0;
        guint32 inputnum_ptr = 0;
        guint num_parsing = 0;
        guint32 temp_ptr = 0;
        guint16 payload_size = 0;
        guint padding = 0;
        guint32 val_range = 32;
        guint iq_sample_bytes = 0;
        guint num_sections = 1;
        guint32 pos  = 0;
        guint prb_loop = 0;

        /* Read the IQ bitwidth choosen by the user */
        iqsample_size = global_oran_sdk_iq_bitwidth_val;

        headerfields_ptr_u = 0;
        output_array_ptr_u = 0;
        current_headersize_u = 0;
        iq_sample_bin_ptr = 0;

       /* No compression if bitwidth is 16 bits */
        if(iqsample_size == 16)
        {
            comp_present = 0;
        }
        headerfields_array_u[21] = iqsample_size;

        for(loop_var = 0; loop_var < BINARY_ARRAY_SIZE; loop_var++)
        {
            iqsample_binary_array[loop_var] = 0;
        }

        len = *plen;

        /* Reading first 16 bytes for transport, common and section headers */
        val = tvb_get_guint8(tvb, *plen);
        *plen += 1;

        itoa(val, temp_num, 16);

        input_num[temp_ptr] = temp_num[0];
        temp_ptr++;

        input_num[temp_ptr] = temp_num[1];
        temp_ptr++;

        while(temp_ptr < val_range)
        {
            val = tvb_get_guint8(tvb, *plen);
            *plen += 1;

            itoa(val, temp_num, 16);

            if(strlen(temp_num) == 1)
            {
            input_num[temp_ptr] = '0';
            temp_ptr++;

            input_num[temp_ptr] = temp_num[0];
            temp_ptr++;
            }
            else
            {
            input_num[temp_ptr] = temp_num[0];
            temp_ptr++;

            input_num[temp_ptr] = temp_num[1];
            temp_ptr++;
            }
        }

        while(headersize_ptr < IQ_SAMPLES_HEADER_INDEX)
        {
            char broken_num[DISECTION_NUM_SIZE];

            current_headersize_u = headersizes_array[headersize_ptr];

            for(loop_var = 0; loop_var < DISECTION_NUM_SIZE; loop_var++)
            {
                broken_num[loop_var] = '\0';
            }

            for(loop_var = 0; loop_var < 2 * current_headersize_u; loop_var++)
            {
                broken_num[loop_var] = input_num[inputnum_ptr];
                inputnum_ptr++;
            }

            /* Hexa to Decimal */
            decimal_num = HexaToDecimal(broken_num);

            /* Decimal to Binary */
            DecimalToBinary(decimal_num, U_PLANE_HEADER_DATA);

            /* Disected according to field size for header fields */
            Disection(U_PLANE_HEADER_DATA);

            headersize_ptr ++;

            /* After the header fields have been dissected */
            if (headersize_ptr == 3)
            {
                numPrbu_value = output_array_u[20 + pos];
                pos += (2 * IQ_COUNT * numPrbu_value) + NUM_SECTION_HEADER_FIELDS;
                if(comp_present)
                {
                     pos += numPrbu_value;
                }

                prb_loop = numPrbu_value;

               /* To dissect as per no of prbs */
                while(prb_loop)
                {
                    /*
                     * If compression is preset, we have "exponent" field.
                     * This field is of one byte.
                     */
                    if(comp_present)
                    {
                        char broken_num[DISECTION_NUM_SIZE];
                        current_headersize_u = headersizes_array[headersize_ptr];
                        headerfields_ptr_u = IQ_BITWIDTH_PTR - 1;
                        val_range += 2;

                        while(temp_ptr < val_range)
                        {
                            val = tvb_get_guint8(tvb, *plen);
                            *plen += 1;

                            itoa(val, temp_num, 16);

                            if(strlen(temp_num) == 1)
                            {
                                input_num[temp_ptr] = '0';
                                temp_ptr++;

                                input_num[temp_ptr] = temp_num[0];
                                temp_ptr++;
                            }
                            else
                            {
                                input_num[temp_ptr] = temp_num[0];
                                temp_ptr++;

                                input_num[temp_ptr] = temp_num[1];
                                temp_ptr++;
                            }
                        }

                        for(loop_var = 0; loop_var < DISECTION_NUM_SIZE; loop_var++)
                        {
                            broken_num[loop_var] = '\0';
                        }

                        for(loop_var = 0; loop_var < 2; loop_var++)
                        {
                            broken_num[loop_var] = input_num[inputnum_ptr];
                            inputnum_ptr++;
                        }

                        /* Hexa to Decimal */
                        decimal_num = HexaToDecimal(broken_num);

                        /* Decimal to Binary */
                        DecimalToBinary(decimal_num, U_PLANE_HEADER_DATA);

                        /* Disect one byte exponent field */
                        Disection(U_PLANE_HEADER_DATA);
                    }

                    /* Determining the total no of bytes to be read for 1 prb */
                    iq_sample_bytes = (2 * IQ_COUNT * iqsample_size) / BIT_SIZE;
                    current_headersize_u = iq_sample_bytes;
                    iq_sample_bin_ptr = 0;

                    for(loop_var = 0; loop_var < BINARY_ARRAY_SIZE; loop_var++)
                    {
                        iqsample_binary_array[loop_var] = 0;
                    }

                    while(iq_sample_bytes)
                    {
                        char broken_num[DISECTION_NUM_SIZE];
                        val_range += 2;

                        while(temp_ptr < val_range)
                        {
                            val = tvb_get_guint8(tvb, *plen);
                            *plen += 1;

                            itoa(val, temp_num, 16);

                            if(strlen(temp_num) == 1)
                            {
                                input_num[temp_ptr] = '0';
                                temp_ptr++;

                                input_num[temp_ptr] = temp_num[0];
                                temp_ptr++;
                            }
                            else
                            {
                                input_num[temp_ptr] = temp_num[0];
                                temp_ptr++;

                                input_num[temp_ptr] = temp_num[1];
                                temp_ptr++;
                            }
                        }

                        for(loop_var = 0; loop_var < DISECTION_NUM_SIZE; loop_var++)
                        {
                            broken_num[loop_var] = '\0';
                        }

                        for(loop_var = 0; loop_var < 2 ; loop_var++)
                        {
                            broken_num[loop_var] = input_num[inputnum_ptr];
                            inputnum_ptr++;
                        }

                        /* Hexa to Decimal */
                        decimal_num = HexaToDecimal(broken_num);

                        /* Decimal to Binary */
                        DecimalToBinaryIqsamples(decimal_num);

                        iq_sample_bytes --;
                    }

                    headerfields_ptr_u = IQ_BITWIDTH_PTR;
                    /* Disecting IQ samples */
                    Disection(IQ_SAMPLE_DATA);

                    prb_loop --;
                }

                payload_size = output_array_u[4] + TRANSPORT_HEADER_OFFSET;
                padding = payload_size % PAYLOAD_OFFSET;

                /*
                 * If condition to check if multiple sections are present
                 * in a single u plane message. If no of bytes read upto this point is less
                 * than the payload present, indicated we still have more data to be read
                 * and dissected.
                 */
                if((payload_size - (val_range / 2)) > 0)
                {
                     headersize_ptr = 2;
                     num_sections++;
                     val_range += 2 * 4;
                     headerfields_ptr_u = SECTION_HEADER_PTR;

                     while(temp_ptr < val_range)
                     {
                         val = tvb_get_guint8(tvb, *plen);
                         *plen += 1;

                         itoa(val, temp_num, 16);

                         if(strlen(temp_num) == 1)
                         {
                             input_num[temp_ptr] = '0';
                             temp_ptr++;

                             input_num[temp_ptr] = temp_num[0];
                             temp_ptr++;
                         }
                         else
                         {
                             input_num[temp_ptr] = temp_num[0];
                             temp_ptr++;

                             input_num[temp_ptr] = temp_num[1];
                             temp_ptr++;
                         }
                     }
                }
            }
       }

        /* Displaying the dissected values stored in output array */

        *plen = len;

        oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
        param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 0, "UPlane");

        ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 8, "TransportHeader");
        oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

        proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriVersion,
        tvb, *plen, 1, output_array_u[0]);
        proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriReserved,
        tvb, *plen, 1, output_array_u[1]);
        proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriConcatenation,
        tvb, *plen, 1, output_array_u[2]);
        *plen += 1;

        concat_bit = output_array_u[2];

        proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriMessage, tvb, *plen, 1, output_array_u[3]);
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriPayload, tvb, *plen, 2, output_array_u[4]);
        *plen += 2;

        proto_tree_add_uint(oran_sdk_msg_dsc1, ecpriRtPcid, tvb, *plen, 2, output_array_u[5]);
        *plen += 2;

        proto_tree_add_uint(oran_sdk_msg_dsc1, sequenceid, tvb, *plen, 1, output_array_u[6]);
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, e_bit, tvb, *plen, 1, output_array_u[7]);

        proto_tree_add_uint(oran_sdk_msg_dsc1, subSequenceid, tvb, *plen, 1, output_array_u[8]);
        *plen += 1;

        ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 4, "CommonHeader");
        oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

        proto_tree_add_uint(oran_sdk_msg_dsc1, dataDirection,
        tvb, *plen, 1, output_array_u[9]);
        proto_tree_add_uint(oran_sdk_msg_dsc1, payloadVersion,
        tvb, *plen, 1, output_array_u[10]);
        proto_tree_add_uint(oran_sdk_msg_dsc1, filterIndex,
        tvb, *plen, 1, output_array_u[11]);
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, frameId,
        tvb, *plen, 1, output_array_u[12]);
        *plen += 1;

        proto_tree_add_uint(oran_sdk_msg_dsc1, subframeId,
        tvb, *plen, 1, output_array_u[13]);
        proto_tree_add_uint(oran_sdk_msg_dsc1, slotID,
        tvb, *plen, 1, output_array_u[14]);
        *plen += 1;
        proto_tree_add_uint(oran_sdk_msg_dsc1, symbolid,
        tvb, *plen, 1, output_array_u[15]);
        *plen += 1;

        display_ptr = DISPLAY_INDEX_START_POS;

       /* For case of multiple sections in a single u plane. */
        while(num_sections)
        {
            ti1 = proto_tree_add_protocol_format
                (oran_sdk_msg_dsc, proto_oran_sdk, tvb, *plen, 4, "SectionHeader");
            oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

            proto_tree_add_uint(oran_sdk_msg_dsc1, sectionID,
                tvb, *plen, 2, output_array_u[display_ptr]);display_ptr++;
            proto_tree_add_uint(oran_sdk_msg_dsc1, rb,
                tvb, *plen, 1, output_array_u[display_ptr]);display_ptr++;
            proto_tree_add_uint(oran_sdk_msg_dsc1, symInc,
                tvb, *plen, 1, output_array_u[display_ptr]);display_ptr++;
            *plen += 2;

            proto_tree_add_uint(oran_sdk_msg_dsc1, startPrbu,
                tvb, *plen, 2, output_array_u[display_ptr]);display_ptr++;
            proto_tree_add_uint(oran_sdk_msg_dsc1, numPrbu,
                tvb, *plen, 2, output_array_u[display_ptr]);
            *plen += 2;
            num_prb = output_array_u[display_ptr];display_ptr++;

            for(loop_var1 = 0; loop_var1 < num_prb; loop_var1++)
            {
                ti1 = proto_tree_add_protocol_format
                    (oran_sdk_msg_dsc, proto_oran_sdk, tvb, *plen, 4, "PRB[%d]", loop_var1);
                oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree2);

                if(comp_present)
                {
                    proto_tree_add_uint(oran_sdk_msg_dsc1, exponent,
                        tvb, *plen, 1, output_array_u[display_ptr]);display_ptr++;
                    *plen += 1;
                }

                for(loop_var2 = 0; loop_var2 < IQ_COUNT; loop_var2++)
                {
                    if(iqsample_size == 16)
                    {
                        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
                            tvb, *plen, 4, "i/q[%d]", loop_var2);
                        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
                            ett_oran_sdk_msg_data_subtree1);

                        proto_tree_add_uint(oran_sdk_msg_dsc2, iSample_2bytes,
                            tvb, *plen, 2, output_array_u[display_ptr]);
                        *plen += 2;
                        display_ptr++;

                        proto_tree_add_uint(oran_sdk_msg_dsc2, qSample_2bytes,
                            tvb, *plen, 2, output_array_u[display_ptr]);
                        *plen += 2;
                        display_ptr++;
                    }
                    else
                    {
                        ti2 = proto_tree_add_protocol_format(oran_sdk_msg_dsc1, proto_oran_sdk,
                            tvb, *plen, 2, "i/q[%d]", loop_var2);
                        oran_sdk_msg_dsc2 = proto_item_add_subtree(ti2,
                            ett_oran_sdk_msg_data_subtree1);

                        proto_tree_add_uint(oran_sdk_msg_dsc2, iSample_1byte,
                            tvb, *plen, 1, output_array_u[display_ptr]);
                        *plen += 1;
                        display_ptr++;

                        proto_tree_add_uint(oran_sdk_msg_dsc2, qSample_1byte,
                            tvb, *plen, 1, output_array_u[display_ptr]);
                        *plen += 1;
                        display_ptr++;
                    }
                }
            }
            num_sections--;
        }
    }
}

void dissect_ORAN_E_SYNC_SLOT_REQ(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, guint32 *plen)
{
    proto_tree *oran_sdk_message_header_tree = NULL;
    proto_tree *oran_sdk_msg_dsc = NULL;
    proto_item *param;
    proto_tree *oran_sdk_msg_dsc1 = NULL;
    proto_item *ti1;

    guint32 val;

    oran_sdk_msg_dsc = proto_item_add_subtree(tree, ett_oran_sdk_msg_header);
    param = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "SYNC_SLOT_REQ");

    ti1 = proto_tree_add_protocol_format(oran_sdk_msg_dsc, proto_oran_sdk,
        tvb, *plen, 2, "SLOT ID");
    oran_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_oran_sdk_msg_data_subtree1);

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, slotid, tvb, *plen, 1, val);
    *plen += 1;

    val = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(oran_sdk_msg_dsc1, flag, tvb, *plen, 1, val);
    *plen += 1;

    return;
}

static void dissect_oran_msg_data(tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, int msg_type, guint32 *plen)
{
    proto_item *ti;
    guint8 i = 0;

    switch (msg_type)
    {
        case  E_CPRI_C_PLANE: // C Plane message
              col_add_str(pinfo->cinfo, COL_INFO, "E_CPRI_C_PLANE");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_Ecpri_C_Plane(tvb, pinfo, ti, plen);
        break;

        case  E_CPRI_U_PLANE: // U Plane message
              col_add_str(pinfo->cinfo, COL_INFO, "E_CPRI_U_PLANE");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_Ecpri_U_Plane(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_SYNC_SLOT_REQ: // Sync Slot Req message
              col_add_str(pinfo->cinfo, COL_INFO, "dissect_ORAN_E_SYNC_SLOT_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_SYNC_SLOT_REQ(tvb, pinfo, ti, plen);
        break;

        // M Plane Messages
        case  ORAN_E_PNF_CAPABILITY_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_CAPABILITY_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_CAPABILITY_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PNF_CAPABILITY_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_CAPABILITY_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_CAPABILITY_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PNF_CONFIG_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_CONFIG_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_CONFIG_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PNF_CONFIG_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_CONFIG_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_CONFIG_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PNF_START_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_START_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_START_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PNF_START_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_START_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_START_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PNF_STOP_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_STOP_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_STOP_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PNF_STOP_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PNF_STOP_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PNF_STOP_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_CAPABILITY_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_CAPABILITY_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_CAPABILITY_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_CAPABILITY_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_CAPABILITY_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_CAPABILITY_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_CONFIG_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_CONFIG_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_CONFIG_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_CONFIG_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_CONFIG_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_CONFIG_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_START_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_START_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_START_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_START_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_START_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_START_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_STOP_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_STOP_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_STOP_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_STOP_RSP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_STOP_RSP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_STOP_RSP(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_GET_STATS_REQ:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_GET_STATS_REQ");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_GET_STATS_REQ(tvb, pinfo, ti, plen);
        break;

        case  ORAN_E_PHY_GET_STATS_RESP:
              col_add_str(pinfo->cinfo, COL_INFO, "ORAN_E_PHY_GET_STATS_RESP");
              ti = proto_tree_add_protocol_format(tree, proto_oran_sdk, tvb, *plen, -1,
                  "Message Data (%s)", val_to_str(msg_type, oran_msg_header_string, "Unknown"));
              dissect_ORAN_E_PHY_GET_STATS_RESP(tvb, pinfo, ti, plen);
        break;


        default:
      //TODO;
      ;
    }

    return;
}

static void dissect_oran_sdk(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
    proto_tree *oran_sdk_msg_header_tree = NULL;
    guint32 val;
    guint32 pi_e_type;
    proto_item *ti;
    guint8 i = 0;
    guint32 len = 0, store_len = 0;
    guint32 message_type = 0;

    if (tree == NULL) return;

    /* Clear out stuff in the info column */
    if (check_col(pinfo->cinfo, COL_PROTOCOL))
        col_set_str(pinfo->cinfo, COL_PROTOCOL, PROTO_TAG_ORAN_SDK);

    /* Reading buffer to know pi_e_type */
    val = tvb_get_guint8(tvb, len);
    len += 1;
    val = tvb_get_guint8(tvb, len);
    pi_e_type = val;
    len += 7;

    if(pi_e_type == ORU_TYPE)
    {
        store_len = len;

        val = tvb_get_guint8(tvb, len);
        len += 1;

        val = tvb_get_guint8(tvb, len);
        len += 1;

        dissect_oran_msg_data(tvb, pinfo, tree, val, &store_len);
    }

    else if(pi_e_type == L1_TYPE)
    {
        message_type = oran_tvb_get_ntohs(tvb, len);

        if(message_type >= ORAN_E_PNF_CAPABILITY_REQ && message_type <= ORAN_E_PHY_STOP_RSP)
        {
            dissect_oran_msg_data(tvb, pinfo, tree, message_type, &len);
        }

        else if (message_type == ORAN_E_PHY_GET_STATS_REQ ||
            message_type == ORAN_E_PHY_GET_STATS_RESP)
        {
            dissect_oran_msg_data(tvb, pinfo, tree, message_type, &len);
        }

        else if (message_type == ORAN_E_SYNC_SLOT_REQ)
        {
            ti = proto_tree_add_protocol_format
                (tree, proto_oran_sdk, tvb, len, 13, "MessageHeader");
            oran_sdk_msg_header_tree = proto_item_add_subtree(ti, ett_oran_sdk_msg_header);

            proto_tree_add_uint(oran_sdk_msg_header_tree, message_id,
                tvb, len, 2, message_type);
            len += 2;

            val = oran_tvb_get_ntohs(tvb, len);
            proto_tree_add_uint(oran_sdk_msg_header_tree, length, tvb, len, 2, val);
            len += 2;

            val = tvb_get_guint8(tvb, len);
            proto_tree_add_uint(oran_sdk_msg_header_tree, segmentNum, tvb, len, 1, val);
            len += 1;

            val = tvb_get_guint8(tvb, len);
            proto_tree_add_uint(oran_sdk_msg_header_tree, flag, tvb, len, 1, val);
            len += 1;

            val = oran_tvb_get_ntohs(tvb, len);
            proto_tree_add_uint(oran_sdk_msg_header_tree, sequenceNum, tvb, len, 2, val);
            len += 2;

            val = oran_tvb_get_ntohl(tvb, len);
            proto_tree_add_uint(oran_sdk_msg_header_tree, timestamp, tvb, len, 4, val);
            len += 4;

            val = tvb_get_guint8(tvb, len);
            len += 1;

            dissect_oran_msg_data(tvb, pinfo, tree, message_type, &len);
        }
    }

    return;
}


