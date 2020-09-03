/* packetrfapi.c
* Copyright (c) 2019-2020 The Linux Foundation. All rights reserved.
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
# include "config.h"
#endif
#include <stdio.h>
#include <glib.h>
#include <math.h>
#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/tvbuff-int.h>
#include <epan/tvbuff.h>
#include <epan/pint.h>
#include <epan/reassemble.h>
#include <epan/value_string.h>
#include "packetrfapi.h"
#include <string.h>

guint16  vend_spec_len;
guint8   segment;

void proto_reg_handoff_rfapi_sdk(void)
{
  static gboolean initialized = FALSE;
  if (!initialized)
  {
    data_handle = find_dissector("rfapi_sdk");
    rfapi_sdk_handle = create_dissector_handle(dissect_rfapi_sdk, proto_rfapi_sdk);
  }
}

void proto_register_rfapi_sdk(void)
{
  static hf_register_info hf[] = {
    { &hf_rfapi_sdk_msg_header_type,
    { "Msg ID", "common_sdk.msg_header.type",
    FT_UINT8, BASE_HEX, VALS(rfapi_msg_header_string), 0x0,
    NULL, HFILL } },
    { &hf_rfapi_sdk_msg_header_len_ven,
    { "Length", "rfapi_sdk.msg_length.len_ven",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &hf_rfapi_sdk_msg_header_len_body,
    { "Segment Number", "rfapi_sdk.msg_seg_num.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &hf_rfapi_sdk_msg_header_len_flag,
    { "Flag", "rfapi_sdk.msg_flag.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &hf_rfapi_sdk_msg_header_len_sequence,
    { "Sequence Num", "rfapi_sdk.msg_seq_num.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &hf_rfapi_sdk_msg_header_len_timestamp,
    { "Timestamp", "rfapi_sdk.msg_timestamp.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &status2,
    { "status", "rfapi_sdk.msg_status2.type",
    FT_UINT32, BASE_HEX, VALS(rfapi_status_string), 0x0,
    NULL, HFILL } },
    { &scs,
    { "scs", "rfapi_sdk.msg_scs.type",
    FT_UINT8, BASE_HEX, VALS(rfapi_scs_freq_string), 0x0,
    NULL, HFILL } },
    { &execnow,
    { "execNow", "rfapi_sdk.msg_execnow.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slot1,
    { "slot", "rfapi_sdk.msg_slot1.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &systemframe,
    { "system frame", "rfapi_sdk.msg_sys_frame.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &subframe,
    { "sub frame", "rfapi_sdk.msg_subframe.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &frame,
    { "frame", "rfapi_sdk.msg_frame.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numTxPaths,
    { "numTxPaths", "rfapi_sdk.msg_numtxpaths.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathId2,
    { "pathId", "rfapi_sdk.msg_pathid2.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPowerDbm,
    { "txPowerDbm", "rfapi_sdk.msg_txpowerdbm.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numCarriers,
    { "numCarriers", "rfapi_sdk.msg_numcarriers.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numPathsPerCarrier,
    { "numPathsPerCarrier", "rfapi_sdk.msg_numpathspercarrier.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &band,
    { "band", "rfapi_sdk.msg_band.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &carrierId,
    { "carrierId", "rfapi_sdk.msg_carrierid.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathId1,
    { "pathId", "rfapi_sdk.msg_pathid1.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathId,
    { "pathId", "rfapi_sdk.msg_pathid.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &bandwidth1,
    { "bandwidth", "rfapi_sdk.msg_bandwidth1.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &frequency1,
    { "frequency", "rfapi_sdk.msg_frequency1.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &num_reg_read,
    { "num_reg_read", "rfapi_sdk.msg_num_reg_read.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &reg_address,
    { "reg_address", "rfapi_sdk.msg_reg_address.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &num_reg_write,
    { "num_reg_write", "rfapi_sdk.msg_num_reg_write.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &reg_addr_write,
    { "reg_addr_write", "rfapi_sdk.reg_addr_write.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &reg_value_write,
    { "reg_value_write", "rfapi_sdk.msg_reg_value_write.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &num_reg_read_rsp,
    { "num_reg_read_rsp", "rfapi_sdk.msg_num_reg_read_rsp.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &reg_addr1,
    { "reg_addr1", "rfapi_sdk.reg_addr1.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &reg_value1,
    { "reg_value1", "rfapi_sdk.msg_reg_value1.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
  };

  static gint* ett[] = {
  &ett_rfapi_sdk_msg_header,
  &ett_rfapi_sdk_msg_data,
  &ett_rfapi_sdk_msg_data_subtree1,
  &ett_rfapi_sdk_msg_data_subtree2,
  &ett_rfapi_sdk_msg_data_subtree3,
  &ett_rfapi_sdk_msg_data_subtree4,
  &ett_msg_fragment,
  &ett_msg_fragments
  };
  proto_rfapi_sdk = proto_register_protocol("RFAPI SDK Protocol", "* RFAPI SDK *", "rfapi_sdk");
  proto_register_field_array(proto_rfapi_sdk, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  register_dissector("rfapi_sdk", dissect_rfapi_sdk, proto_rfapi_sdk);
}

static guint16
sci_tvb_get_ntohs(tvbuff_t* tvb, const gint offset)
{
  if (global_rfapi_sdk_BIG_ENDIAN)
    return tvb_get_ntohs(tvb, offset);
  else
    return tvb_get_letohs(tvb, offset);
}

static guint32
sci_tvb_get_ntoh24(tvbuff_t* tvb, const gint offset)
{
  if (global_rfapi_sdk_BIG_ENDIAN)
    return tvb_get_ntoh24(tvb, offset);
  else
    return tvb_get_letoh24(tvb, offset);
}

static guint32
sci_tvb_get_ntohl(tvbuff_t* tvb, const gint offset)
{
  if (global_rfapi_sdk_BIG_ENDIAN)
    return tvb_get_ntohl(tvb, offset);
  else
    return tvb_get_letohl(tvb, offset);
}

static guint64
sci_tvb_get_ntoh40(tvbuff_t* tvb, const gint offset)
{
  if (global_rfapi_sdk_BIG_ENDIAN)
    return tvb_get_ntoh40(tvb, offset);
  else
    return tvb_get_letoh40(tvb, offset);
}

static guint64
sci_tvb_get_ntoh48(tvbuff_t* tvb, const gint offset)
{
  if (global_rfapi_sdk_BIG_ENDIAN)
    return tvb_get_ntoh48(tvb, offset);
  else
    return tvb_get_letoh48(tvb, offset);
}

static guint64
sci_tvb_get_ntoh56(tvbuff_t* tvb, const gint offset)
{
  if (global_rfapi_sdk_BIG_ENDIAN)
    return tvb_get_ntoh56(tvb, offset);
  else
    return tvb_get_letoh56(tvb, offset);
}

static guint64
sci_tvb_get_ntoh64(tvbuff_t* tvb, const gint offset)
{
  if (global_rfapi_sdk_BIG_ENDIAN)
    return tvb_get_ntoh64(tvb, offset);
  else
    return tvb_get_letoh64(tvb, offset);
}

int
bitExtracted(guint16 number, int k, int p)
{
  return (((1 << k) - 1) & (number >> (p - 1)));
}

int
has_message_data(guint16 header_type)
{
  switch(header_type)
  {
    case RF_START_REQ:
    case RF_STOP_REQ:
      return 0;
    default:
      return 1;
  }
}

static void
dissect_rf_enable_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8 exec_now;
  guint8 slott;
  guint8 scst;
  guint16 frameT;
  guint32  exectime1;
  proto_item* ti1;
  guint16 systemframet;
  guint8 subframet;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  exec_now = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, execnow, tvb, *plen, sizeof(exec_now), exec_now);
  *plen += sizeof(exec_now);
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                       *plen, sizeof(exectime1),
  "execTime: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen,
                      sizeof(subframet), systemframet);
  subframet = bitExtracted(frameT,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
  *plen += sizeof(subframet);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, sizeof(subframet), subframet);
  *plen += sizeof(subframet);
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, sizeof(slott), slott);
  *plen += sizeof(slott);
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, sizeof(scst), scst);
  *plen += sizeof(scst);
}

static void
dissect_rf_disable_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8 exec_now;
  guint8 slott;
  guint8 scst;
  guint16 frameT;
  guint16 systemframet;
  guint8 subframet;
  guint32  exectime1;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  exec_now = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, execnow, tvb, *plen, sizeof(exec_now), exec_now);
  *plen += sizeof(exec_now);
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
                                       sizeof(exectime1),"execTime: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen,
                      sizeof(subframet), systemframet);
  subframet = bitExtracted(frameT,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
  *plen += sizeof(subframet);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, sizeof(subframet), subframet);
  *plen += sizeof(subframet);
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, sizeof(slott), slott);
  *plen += sizeof(slott);
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, sizeof(scst), scst);
  *plen += sizeof(scst);
}

static void
dissect_rf_set_tx_power_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 pathIdt;
  gint16 txPowerDbmt;
  guint16 txPowerPatht;
  guint16 Num1_PDU_TLVs;
  gint16 var;
  guint8 sizePerIteration = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  txPowerPatht = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numTxPaths, tvb, *plen, sizeof(txPowerPatht),
                      txPowerPatht);
  *plen += sizeof(txPowerPatht);
  sizePerIteration = sizeof(pathIdt) + sizeof(txPowerDbmt);
  for (Num1_PDU_TLVs = 0; Num1_PDU_TLVs < txPowerPatht; Num1_PDU_TLVs++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                         *plen, sizePerIteration,"txPath[%d]",
                                          Num1_PDU_TLVs);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    pathIdt = sci_tvb_get_ntohs(tvb, *plen);
    if(Num1_PDU_TLVs == 0)
    {
      proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId1, tvb, *plen, sizeof(pathIdt), pathIdt);
      *plen += sizeof(pathIdt);
    }
    if(Num1_PDU_TLVs == 1)
    {
      proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId2, tvb, *plen, sizeof(pathIdt), pathIdt);
      *plen += sizeof(pathIdt);
    }
    txPowerDbmt = sci_tvb_get_ntohs(tvb, *plen);
    var = (short)txPowerDbmt;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, txPowerDbm, tvb, *plen, sizeof(txPowerDbmt), var);
    *plen += sizeof(txPowerDbmt);
  }
}

static void
dissect_rf_read_reg_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 numRegReadt;
  guint32 regAddrt;
  guint16 number_reg;
  guint8 sizePerIteration = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numRegReadt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, num_reg_read, tvb, *plen, sizeof(numRegReadt),
                      numRegReadt);
  *plen += sizeof(numRegReadt);
  sizePerIteration = sizeof(regAddrt);
  for (number_reg = 0; number_reg < numRegReadt; number_reg++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                         *plen, sizePerIteration,"numRegRead[%d]",
                                          number_reg);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    regAddrt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, reg_address, tvb, *plen,
                        sizeof(regAddrt), regAddrt);
    *plen += sizeof(regAddrt);
  }
}

static void
dissect_rf_write_reg_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 numRegWritet;
  guint32 regAddrt;
  guint32 regValuet;
  guint16 number_reg;
  guint8 sizePerIteration = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numRegWritet = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, num_reg_write, tvb, *plen, sizeof(numRegWritet),
                      numRegWritet);
  *plen += sizeof(numRegWritet);
  sizePerIteration = sizeof(regAddrt)+sizeof(regValuet);
  for (number_reg = 0; number_reg < numRegWritet; number_reg++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                         *plen, sizePerIteration,"numRegWrite[%d]",
                                          number_reg);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    regAddrt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, reg_addr_write, tvb, *plen,
                        sizeof(regAddrt), regAddrt);
    *plen += sizeof(regAddrt);
    regValuet = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, reg_value_write, tvb, *plen,
                        sizeof(regValuet), regValuet);
    *plen += sizeof(regValuet);
  }
}

static void
dissect_rf_config_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16  pathIdt;
  guint16  numCarrierst;
  guint16  numPathsPerCarriert;
  guint16  bandt;
  guint32  bandwidth1t;
  guint32  frequency1t;
  guint16  carrierIdt;
  guint16  num_carr;
  guint16  num_path;
  guint8 sizePerIteration = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numCarrierst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numCarriers, tvb, *plen, sizeof(numCarrierst),
                      numCarrierst);
  *plen += sizeof(numCarrierst);
  numPathsPerCarriert = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numPathsPerCarrier, tvb, *plen,
                      sizeof(numPathsPerCarriert), numPathsPerCarriert);
  *plen += sizeof(numPathsPerCarriert);
  bandt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, band, tvb, *plen, sizeof(bandt), bandt);
  *plen += sizeof(bandt);
  sizePerIteration = sizeof(carrierIdt) + sizeof(pathIdt) + sizeof(bandwidth1t)
                   + sizeof(frequency1t);
  for (num_carr = 0; num_carr < numCarrierst; num_carr++)
  {
    for(num_path = 0; num_path < numPathsPerCarriert; num_path++)
    {
     ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
                                          sizePerIteration,"Carrier[%d]Path[%d]",
                                          num_carr,num_path);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    carrierIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, carrierId, tvb, *plen, sizeof(carrierIdt),
                        carrierIdt);
    *plen += sizeof(carrierIdt);
    pathIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId, tvb, *plen, sizeof(pathIdt), pathIdt);
    *plen += sizeof(pathIdt);
    bandwidth1t = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, bandwidth1, tvb, *plen, sizeof(bandwidth1t),
                        bandwidth1t);
    *plen += sizeof(bandwidth1t);
    frequency1t = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, frequency1, tvb, *plen, sizeof(frequency1t),
                        frequency1t);
    *plen += sizeof(frequency1t);
    }
  }
}

static void
dissect_rf_stop_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_start_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_set_tx_power_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_read_reg_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  guint16 numRegReadt;
  guint32 regAddrt;
  guint32 regValuet;
  guint16 number_reg;
  guint8 sizePerIteration = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
  numRegReadt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, num_reg_read_rsp, tvb, *plen, sizeof(numRegReadt),
                      numRegReadt);
  *plen += sizeof(numRegReadt);
  sizePerIteration = sizeof(regAddrt)+sizeof(regValuet);
  for (number_reg = 0; number_reg < numRegReadt; number_reg++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                         *plen, sizePerIteration,"numRegRsp[%d]",
                                          number_reg);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    regAddrt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, reg_addr1, tvb, *plen,
                        sizeof(regAddrt), regAddrt);
    *plen += sizeof(regAddrt);
    regValuet = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, reg_value1, tvb, *plen,
                        sizeof(regValuet), regValuet);
    *plen += sizeof(regValuet);
  }
}

static void
dissect_rf_write_reg_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_disable_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_enable_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rfapi_msg_data(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, int msg_type, guint32* plen)
{
  proto_item* ti;
  ti = proto_tree_add_protocol_format(tree, proto_rfapi_sdk, tvb, *plen, -1,
    "Message Data (%s)", val_to_str(msg_type, rfapi_msg_header_string, "Unknown"));
  switch (msg_type)
  {
    case RF_ENABLE_REQ:
      dissect_rf_enable_req(tvb, pinfo, ti, plen);
      break;
    case RF_DISABLE_REQ:
      dissect_rf_disable_req(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_REQ:
      dissect_rf_config_req(tvb, pinfo, ti, plen);
      break;
    case RF_STOP_RSP:
      dissect_rf_stop_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_START_RSP:
      dissect_rf_start_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_RSP:
      dissect_rf_config_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_DISABLE_RSP:
      dissect_rf_disable_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_ENABLE_RSP:
      dissect_rf_enable_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_TX_POWER_REQ:
      dissect_rf_set_tx_power_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_TX_POWER_RSP:
      dissect_rf_set_tx_power_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_READ_REG_REQ:
      dissect_rf_read_reg_req(tvb, pinfo, ti, plen);
      break;
    case RF_READ_REG_RSP:
      dissect_rf_read_reg_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_WRITE_REG_REQ:
      dissect_rf_write_reg_req(tvb, pinfo, ti, plen);
      break;
    case RF_WRITE_REG_RSP:
      dissect_rf_write_reg_rsp(tvb, pinfo, ti, plen);
      break;

    default:
      proto_item_append_text(ti, " Dissecting of this message type is not supported");
  }
}

static void
dissect_rfapi_sdk(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree)
{
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_header_tree = NULL;
  guint16 msg_header_val;
  guint8 val8;
  guint8 flag;
  guint16 msg_header_type = 0;
  guint32 msg_header_timestamp = 0;
  guint32 len = 0;
  if (tree == NULL) return;
  if (check_col(pinfo->cinfo, COL_PROTOCOL))
    col_set_str(pinfo->cinfo, COL_PROTOCOL, PROTO_TAG_rfapi_sdk);
  ti = proto_tree_add_protocol_format(tree, proto_rfapi_sdk, tvb, len, SIZE_OF_COMMON_MSG_HEADER,
    "Common Message Header");
  rfapi_sdk_msg_header_tree = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_header);
  msg_header_type = sci_tvb_get_ntohs(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_type, tvb, len,
                      sizeof(msg_header_type), msg_header_type);
  len += sizeof(msg_header_type);
  vend_spec_len = sci_tvb_get_ntohs(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_ven, tvb, len,
                      sizeof(vend_spec_len), vend_spec_len);
  len += sizeof(vend_spec_len);
  segment = tvb_get_guint8(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_body, tvb, len,
                      sizeof(segment), segment);
  len += sizeof(segment);
  flag = tvb_get_guint8(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_flag, tvb, len,
                      sizeof(flag), flag);
  len += sizeof(val8);
  msg_header_val = tvb_get_guint8(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_sequence, tvb, len,
                      sizeof(msg_header_val)/2, msg_header_val);
  len += sizeof(msg_header_val)/2;
  msg_header_timestamp = sci_tvb_get_ntohl(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_timestamp, tvb, len,
                      sizeof(msg_header_timestamp), msg_header_timestamp);
  len += sizeof(msg_header_timestamp);
  if(has_message_data(msg_header_type))
  {
     dissect_rfapi_msg_data(tvb, pinfo, tree, msg_header_type, &len);
  }
}
