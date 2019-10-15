/* packetrfapi.c
* Copyright (c) 2019 The Linux Foundation. All rights reserved.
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
guint16  num_beamst_global;
guint8   location_broken = 0;
guint8   first_half_packet;
guint8   if_half_broken = 0;
guint8   last_param_success = 0;
guint16  num_trx_devices_global = 0;
guint16  num_ants_per_trx_layer_global = 0;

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
    { "Message ID", "rfapi_sdk.msg_id.type",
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
    { &numTrxDevicesh,
    { "numTrxDevices", "rfapi_sdk.msg_numTrxDevicesh.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numAntsPerTrxLayerh,
    { "numAntsPerTrxLayer", "rfapi_sdk.msg_numAntsPerTrxLayerh.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxNumBeamsPerLayer,
    { "maxNumBeamsPerLayer", "rfapi_sdk.msg_maxNumBeamsPerLayer.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxBeamsPerTrxDeviceLayer,
    { "maxBeamsPerTrxDeviceLayer", "rfapi_sdk.msg_maxBeamsPerTrxDeviceLayer.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numRfPaths,
    { "numRfPaths", "rfapi_sdk.msg_numRfPaths.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numBands,
    { "numBands", "rfapi_sdk.msg_numBands.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minTxPower,
    { "minTxPower", "rfapi_sdk.msg_minTxPower.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxTxPower,
    { "maxTxPower", "rfapi_sdk.msg_maxTxPower.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minFreq,
    { "minFreq", "rfapi_sdk.msg_minFreq.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxFreq,
    { "maxFreq", "rfapi_sdk.msg_maxFreq.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minRxGain,
    { "minRxGain", "rfapi_sdk.msg_minRxGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxRxGain,
    { "maxRxGain", "rfapi_sdk.msg_maxRxGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numBeams,
    { "numBeams", "rfapi_sdk.msg_numBeams.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &newBeamId,
    { "newBeamId", "rfapi_sdk.msg_newBeamId.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &oldBeamId,
    { "oldBeamId", "rfapi_sdk.msg_oldBeamId.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &tddSlotMaskTx,
    { "tddSlotMaskTx", "rfapi_sdk.msg_tddSlotMaskTx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &tddSlotMaskRx,
    { "tddSlotMaskRx", "rfapi_sdk.msg_tddSlotMaskRx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numLayers,
    { "numLayers", "rfapi_sdk.msg_numLayers.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &layerNum,
    { "layerNum", "rfapi_sdk.msg_layerNum.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &beamSwitchMaskTx,
    { "beamSwitchMaskTx", "rfapi_sdk.msg_beamSwitchMaskTx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &beamSwitchMaskRx,
    { "beamSwitchMaskRx", "rfapi_sdk.msg_beamSwitchMaskRx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &beamId,
    { "beamId", "rfapi_sdk.msg_beamId.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &beamIdTx,
    { "beamIdTx", "rfapi_sdk.msg_beamIdTx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &beamIdRx,
    { "beamIdRx", "rfapi_sdk.msg_beamIdRx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trxDeviceNum,
    { "trxDeviceNum", "rfapi_sdk.msg_trxDeviceNum.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &powerOn,
    { "powerOn", "rfapi_sdk.msg_powerOn.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &antElement,
    { "antElement", "rfapi_sdk.msg_antElement.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &on_off,
    { "on_off", "rfapi_sdk.msg_on_off.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxPhase,
    { "rxPhase", "rfapi_sdk.msg_rxPhase.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxGain,
    { "rxGain", "rfapi_sdk.msg_rxGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPhase,
    { "txPhase", "rfapi_sdk.msg_txPhase.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txGain,
    { "txGain", "rfapi_sdk.msg_txGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &CodebookIdx,
    { "CodebookIdx", "rfapi_sdk.msg_CodebookIdx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxBeamSwitchesPerSlot,
    { "maxBeamSwitchesPerSlot", "rfapi_sdk.msg_maxBeamSwitchesPerSlot.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxComponentCarriers,
    { "maxComponentCarriers", "rfapi_sdk.msg_maxComponentCarriers.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxBeamsInTrxDeviceLayer,
    { "maxBeamsInTrxDeviceLayer", "rfapi_sdk.msg_maxBeamsInTrxDeviceLayer.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxBeamsInTablePerLayer,
    { "maxBeamsInTablePerLayer", "rfapi_sdk.msg_maxBeamsInTablePerLayer.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minTxSlotLatency,
    { "minTxSlotLatency", "rfapi_sdk.msg_minTxSlotLatency.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minRxSlotLatency,
    { "minRxSlotLatency", "rfapi_sdk.msg_minRxSlotLatency.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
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
    case RF_GET_BEAM_TABLE_REQ:
    case RF_GET_CAPABILITIES_REQ:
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
  proto_tree_add_uint(rfapi_sdk_msg_dsc, execnow, tvb, *plen, 1, exec_now);
  *plen += 1;
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 4,
  "execTime: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,10,1);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen, 1, systemframet);
  subframet = bitExtracted(frameT,6,11);
  *plen += 1;
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, 1, subframet);
  *plen += 1;
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, 1, slott);
  *plen += 1;
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, 1, scst);
  *plen += 1;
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
  proto_tree_add_uint(rfapi_sdk_msg_dsc, execnow, tvb, *plen, 1, exec_now);
  *plen += 1;
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 4,
  "execTime: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,10,1);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen, 1, systemframet);
  subframet = bitExtracted(frameT,6,11);
  *plen += 1;
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, 1, subframet);
  *plen += 1;
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, 1, slott);
  *plen += 1;
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, 1, scst);
  *plen += 1;
}

static void
dissect_rf_set_tx_power_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 pathIdt;
  gint16 txPowerDbmt;
  guint16 txPowerPatht;
  guint16 Num1_PDU_TLVs;
  gint16 var;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  txPowerPatht = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numTxPaths, tvb, *plen, 2, txPowerPatht);
  *plen += 2;
  for (Num1_PDU_TLVs = 0; Num1_PDU_TLVs < txPowerPatht; Num1_PDU_TLVs++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 4,
      "Tx_Path[%d]", Num1_PDU_TLVs);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    pathIdt = sci_tvb_get_ntohs(tvb, *plen);
    if(Num1_PDU_TLVs == 0)
    {
      proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId1, tvb, *plen, 2, pathIdt);
      *plen += 2;
    }
    if(Num1_PDU_TLVs == 1)
    {
      proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId2, tvb, *plen, 2, pathIdt);
      *plen += 2;
    }
    txPowerDbmt = sci_tvb_get_ntohs(tvb, *plen);
    var = (short)txPowerDbmt;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, txPowerDbm, tvb, *plen, 2, var);
    *plen += 2;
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
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numCarrierst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numCarriers, tvb, *plen, 2, numCarrierst);
  *plen += 2;
  numPathsPerCarriert = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numPathsPerCarrier, tvb, *plen, 2, numPathsPerCarriert);
  *plen += 2;
  bandt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, band, tvb, *plen, 2, bandt);
  *plen += 2;
  for (num_carr = 0; num_carr < numCarrierst; num_carr++)
  {
    for(num_path = 0; num_path < numPathsPerCarriert; num_path++)
    {
     ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 12,
      "Carrier[%d]Path[%d]", num_carr,num_path);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    carrierIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, carrierId, tvb, *plen, 2, carrierIdt);
    *plen += 2;
    pathIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId, tvb, *plen, 2, pathIdt);
    *plen += 2;
    bandwidth1t = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, bandwidth1, tvb, *plen, 4, bandwidth1t);
    *plen += 4;
    frequency1t = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, frequency1, tvb, *plen, 4, frequency1t);
    *plen += 4;
    }
  }
}

static void
dissect_rf_hw_config_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16  bandt;
  guint8  numTrxDevicesht;
  guint8  numAntsPerTrxLayerht;
  guint16  maxNumBeamsPerLayert;
  guint16  maxBeamsPerTrxDeviceLayert;
  guint16  numRfPathst;
  guint16  numBandst;
  guint16  num_Bandst;
  gint16  minTxPowert;
  gint16  maxTxPowert;
  guint32  minFreqt;
  guint32  maxFreqt;
  gint16  minRxGaint;
  gint16  maxRxGaint;
  gint16 a = 5;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numTrxDevicesht = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numTrxDevicesh, tvb, *plen, 1, numTrxDevicesht);
  *plen += 1;
  numAntsPerTrxLayerht = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntsPerTrxLayerh, tvb, *plen, 1, numAntsPerTrxLayerht);
  *plen += 1;
  maxNumBeamsPerLayert = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxNumBeamsPerLayer, tvb, *plen, 2, maxNumBeamsPerLayert);
  *plen += 2;
  maxBeamsPerTrxDeviceLayert = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxBeamsPerTrxDeviceLayer, tvb, *plen, 2,
  maxBeamsPerTrxDeviceLayert);
  *plen += 2;
  numRfPathst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numRfPaths, tvb, *plen, 2, numRfPathst);
  *plen += 2;
  numBandst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numBands, tvb, *plen, 2, numBandst);
  *plen += 2;

  for (num_Bandst = 0; num_Bandst < numBandst; num_Bandst++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 18,
      "Band[%d]", num_Bandst);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    bandt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, band, tvb, *plen, 2, bandt);
    *plen += 2;
    minTxPowert =sci_tvb_get_ntohs(tvb, *plen);
    a = (short)minTxPowert;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, minTxPower, tvb, *plen, 2, a);
    *plen += 2;
    maxTxPowert = sci_tvb_get_ntohs(tvb, *plen);
    a = (short)maxTxPowert;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, maxTxPower, tvb, *plen, 2, a);
    *plen += 2;
    minFreqt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, minFreq, tvb, *plen, 4, minFreqt);
    *plen += 4;
    maxFreqt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, maxFreq, tvb, *plen, 4, maxFreqt);
    *plen += 4;
    minRxGaint = sci_tvb_get_ntohs(tvb, *plen);
    a = (short)minRxGaint;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, minRxGain, tvb, *plen, 2, a);
    *plen += 2;
    maxRxGaint = sci_tvb_get_ntohs(tvb, *plen);
    a = (short)maxRxGaint;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, maxRxGain, tvb, *plen, 2, a);
    *plen += 2;
  }
}

static void
dissect_rf_get_capabilities_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8  maxBeamSwitchesPerSlot_temp;
  guint32  size;
  guint8  maxComponentCarriers_temp;
  guint16  maxBeamsInTrxDeviceLayer_temp;
  guint16  maxBeamsInTablePerLayer_temp;
  guint16  minTxSlotLatency_temp;
  guint16  minRxSlotLatency_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  maxBeamSwitchesPerSlot_temp = tvb_get_guint8(tvb, *plen);
  size = sizeof(maxBeamSwitchesPerSlot_temp);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxBeamSwitchesPerSlot, tvb, *plen, size,
                      maxBeamSwitchesPerSlot_temp);
  *plen += size;
  maxComponentCarriers_temp = tvb_get_guint8(tvb, *plen);
  size = sizeof(maxComponentCarriers_temp);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxComponentCarriers, tvb, *plen, size,
                      maxComponentCarriers_temp);
  *plen += size;
  maxBeamsInTrxDeviceLayer_temp = sci_tvb_get_ntohs(tvb, *plen);
  size = sizeof(maxBeamsInTrxDeviceLayer_temp);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxBeamsInTrxDeviceLayer, tvb, *plen, size,
                      maxBeamsInTrxDeviceLayer_temp);
  *plen += size;
  maxBeamsInTablePerLayer_temp = sci_tvb_get_ntohs(tvb, *plen);
  size = sizeof(maxBeamsInTablePerLayer_temp);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxBeamsInTablePerLayer, tvb, *plen, size,
                      maxBeamsInTablePerLayer_temp);
  *plen += size;
  minTxSlotLatency_temp = sci_tvb_get_ntohs(tvb, *plen);
  size = sizeof(minTxSlotLatency_temp);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, minTxSlotLatency, tvb, *plen, size,
                      minTxSlotLatency_temp);
  *plen += size;
  minRxSlotLatency_temp = sci_tvb_get_ntohs(tvb, *plen);
  size = sizeof(minRxSlotLatency_temp);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, minRxSlotLatency, tvb, *plen, size,
                      minRxSlotLatency_temp);
  *plen += size;
}

static void
dissect_rf_load_beam_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16  numBeamst;
  guint16  num_Beamst;
  guint16  newBeamIdt;
  guint16  oldBeamIdt;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numBeamst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numBeams, tvb, *plen, 2, numBeamst);
  *plen += 2;
  for (num_Beamst = 0; num_Beamst < numBeamst; num_Beamst++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 4,
    "numBeam[%d]", num_Beamst);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    newBeamIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, newBeamId, tvb, *plen, 2, newBeamIdt);
    *plen += 2;
    oldBeamIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, oldBeamId, tvb, *plen, 2, oldBeamIdt);
    *plen += 2;
  }
}

static void
dissect_rf_trx_device_ctrl_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8  trxDeviceNumt;
  guint8  powerOnt;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  trxDeviceNumt = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, trxDeviceNum, tvb, *plen, 1, trxDeviceNumt);
  *plen += 1;
  powerOnt = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, powerOn, tvb, *plen, 1, powerOnt);
  *plen += 1;
}

static void
dissect_rf_set_slot_config_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8 slott;
  guint8 scst;
  guint16 frameT;
  guint32  exectime1;
  proto_item* ti1;
  proto_item* ti2;
  guint16 systemframet;
  guint8 subframet;
  guint16  tddSlotMaskt;
  guint8  numLayerst;
  guint8  num_Layerst;
  guint8  num_Symbols;
  guint16  layerNumt;
  guint16  beamSwitchMaskt;
  guint16  beamIdt;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  proto_tree* rfapi_sdk_msg_dsc21 = NULL;
  proto_tree* rfapi_sdk_msg_dsc22 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  tddSlotMaskt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, tddSlotMaskTx, tvb, *plen, 2, tddSlotMaskt);
  *plen += 2;
  tddSlotMaskt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, tddSlotMaskRx, tvb, *plen, 2, tddSlotMaskt);
  *plen += 2;
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 4,
  "execTimeTx: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,10,1);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen, 1, systemframet);
  subframet = bitExtracted(frameT,6,11);
  *plen += 1;
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, 1, subframet);
  *plen += 1;
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, 1, slott);
  *plen += 1;
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, 1, scst);
  *plen += 1;
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, 4,
  "execTimeRx: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,10,1);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen, 1, systemframet);
  subframet = bitExtracted(frameT,6,11);
  *plen += 1;
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, 1, subframet);
  *plen += 1;
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, 1, slott);
  *plen += 1;
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, 1, scst);
  *plen += 1;
  numLayerst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numLayers, tvb, *plen, 1, numLayerst);
  *plen += 1;
  for (num_Layerst = 0; num_Layerst < numLayerst; num_Layerst++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
          SIZE_OF_DATA_PER_LAYER, "numLayer[%d]",num_Layerst);
    rfapi_sdk_msg_dsc21 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    layerNumt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc21, layerNum, tvb, *plen, 2, layerNumt);
    *plen += 2;
    beamSwitchMaskt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc21, beamSwitchMaskTx, tvb, *plen, 2, beamSwitchMaskt);
    *plen += 2;
    beamSwitchMaskt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc21, beamSwitchMaskRx, tvb, *plen, 2, beamSwitchMaskt);
    *plen += 2;
    for (num_Symbols = 0; num_Symbols < NUM_SYMBOLS_PER_SLOT; num_Symbols++)
    {
      ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc21, proto_rfapi_sdk, tvb, *plen,
            SIZE_OF_DATA_PER_SLOT,"symbol[%d]",num_Symbols);
      rfapi_sdk_msg_dsc22 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree1);
      beamIdt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc22, beamIdTx, tvb, *plen, 2, beamIdt);
      *plen += 2;
      beamIdt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc22, beamIdRx, tvb, *plen, 2, beamIdt);
      *plen += 2;

    }
  }
}

static void
set_iterators(int id)
{
  if(id == 1)
  {
    if(num_trx_devices_global != MAX_TRX_DEVICES - 1 && num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
      if_half_broken == 0 && location_broken == 0 && last_param_success == 8)
    {
      num_ants_per_trx_layer_global= 0;
    }
    if(num_trx_devices_global == MAX_TRX_DEVICES - 1 && num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
      if_half_broken == 0 && location_broken == 0 && last_param_success == 8)
    {
      num_trx_devices_global = 0;
      num_ants_per_trx_layer_global= 0;
    }
  }
  else
  {
    if(num_trx_devices_global != MAX_TRX_DEVICES - 1 && num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
      if_half_broken == 0 && location_broken == 0 && last_param_success == 9)
    {
      num_ants_per_trx_layer_global= 0;
    }
    if(num_trx_devices_global == MAX_TRX_DEVICES - 1 && num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
      if_half_broken == 0 && location_broken == 0 && last_param_success == 9)
    {
      num_trx_devices_global = 0;
      num_ants_per_trx_layer_global= 0;
    }
  }
}

static guint16
get_correct_pack_length_set_beam()
{
  /*packet_size_till_ith_from_last is the sum of size of elements in set beam
  starting from last element to ith element*/
  guint16 packet_size_till_ith_from_last[9] ={0,14,12,11,10,8,6,4,2};
  guint16 sum = 0;
  sum += packet_size_till_ith_from_last[location_broken];
  if(if_half_broken)
  {
    sum -= 1;
  }
  return sum;
}

static void
dissect_rf_set_beam_table_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 numBeamst;
  guint16 num_Beamst;
  guint16 numTrxDevices;
  guint16 numAntsPerTrxLayer;
  guint16 beamIdt;
  guint8 trxDeviceNumt;
  guint8 antElementt;
  gint16 on_offt;
  guint16 rxPhaset;
  gint16 rxGaint;
  guint16 txPhaset;
  guint16 packLen;
  gint16 txGaint;
  guint8 second_half_packet;
  gint16 a = 5;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  gint16 packs = vend_spec_len;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    numBeamst = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numBeams, tvb, *plen, 2, numBeamst);
    *plen += 2;
    num_beamst_global = 0;
    last_param_success = 0;
    location_broken = 0;
    if_half_broken = 0;
    num_trx_devices_global = 0;
    num_ants_per_trx_layer_global = 0;
  }
  else
  {
    packs += 2;
  }
  packs -= 13; // length of data - length of "Common Message Header" - sizeof(numBeamst)..
  packLen = 14;
  for (num_Beamst = num_beamst_global; num_Beamst < numBeamst; num_Beamst++)
  {
    for (numTrxDevices = num_trx_devices_global; numTrxDevices < MAX_TRX_DEVICES && packs > 0;
        numTrxDevices++)
    {
      for (numAntsPerTrxLayer = num_ants_per_trx_layer_global;
           numAntsPerTrxLayer < MAX_ANTS_PER_LAYER && packs > 0; numAntsPerTrxLayer++)
      {
        packLen = 14;
        if(location_broken != 0)
        {
          packLen = get_correct_pack_length_set_beam();
        }
        if( packs < 14)
        {
          packLen = packs;
        }
        ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, packLen,
        "Beam[%d] TrxDevices[%d] AntsPerTrxLayer[%d]",num_Beamst,numTrxDevices,numAntsPerTrxLayer);
        rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
        num_beamst_global = num_Beamst;
        num_trx_devices_global = numTrxDevices;
        num_ants_per_trx_layer_global = numAntsPerTrxLayer;
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 1;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 1 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            beamIdt = 0;
            beamIdt = beamIdt | second_half_packet;
            beamIdt = (beamIdt << 8)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen, 1, beamIdt);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            beamIdt = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen, 2, beamIdt);
            last_param_success = 1;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 1 < 0 && packs != 0)
        {
          location_broken = 2;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 1 && (location_broken == 2 || location_broken == 0))
        {
          packs -= 1;
          trxDeviceNumt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, trxDeviceNum, tvb, *plen, 1, trxDeviceNumt);
          last_param_success = 2;
          location_broken = 0;
          *plen += 1;
        }
        if(packs - 1 < 0 && packs != 0)
        {
          location_broken = 3;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 1 && (location_broken == 3 || location_broken == 0))
        {
          packs -= 1;
          antElementt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, antElement, tvb, *plen, 1, antElementt);
          last_param_success = 3;
          location_broken = 0;
          *plen += 1;
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 4;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 4 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            on_offt = 0;
            on_offt = on_offt | second_half_packet;
            on_offt = (on_offt << 8)| (first_half_packet);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, 1, a);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            on_offt = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, 2, a);
            last_param_success = 4;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 5;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 5 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxPhaset = 0;
            rxPhaset = rxPhaset | second_half_packet;
            rxPhaset = (rxPhaset << 8)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen, 1, rxPhaset);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            rxPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen, 2, rxPhaset);
            last_param_success = 5;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 6;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 6 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxGaint = 0;
            rxGaint = rxGaint | second_half_packet;
            rxGaint = (rxGaint << 8)| (first_half_packet);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, 1, a);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            rxGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, 2, a);
            last_param_success = 6;
            location_broken = 0;
            *plen += 2;
          }
        }

        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 7;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 7 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txPhaset = 0;
            txPhaset = txPhaset | second_half_packet;
            txPhaset = (txPhaset << 8)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen, 1, txPhaset);
            *plen += 1;
            location_broken = 0;
            if_half_broken = 0;
          }
          else
          {
            packs -= 2;
            txPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen, 2, txPhaset);
            last_param_success = 7;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 8;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 8 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txGaint = 0;
            txGaint = txGaint | second_half_packet;
            txGaint = (txGaint << 8)| (first_half_packet);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, 1, a);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            txGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, 2, a);
            last_param_success = 8;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 1;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
        }
        set_iterators(1);
      }
    }
  }
  location_broken = last_param_success + 1;
  if(location_broken == 9)
  {
    location_broken = 1;
  }
}

static void
dissect_rf_stop_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_start_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_hw_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_set_tx_power_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_disable_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_enable_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_set_slot_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_trx_device_ctrl_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_load_beam_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static void
dissect_rf_set_beam_table_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, status_temp);
  *plen += 4;
}

static guint16
get_correct_pack_length_get_beam()
{
  /*packet_size_till_ith_from_last is the sum of size of elements in get beam
  starting from last element to ith element*/
  guint16 packet_size_till_ith_from_last[10] ={0,16,14,12,11,10,8,6,4,2};
  guint16 sum = 0;
  sum += packet_size_till_ith_from_last[location_broken];
  if(if_half_broken)
  {
  sum -= 1;
  }
  return sum;
}


static void
dissect_rf_get_beam_table_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 numBeamst;
  guint16 num_Beamst;
  guint16 numTrxDevices;
  guint16 numAntsPerTrxLayer;
  guint16 beamIdt;
  guint8 trxDeviceNumt;
  guint8 antElementt;
  guint16 CodebookIdxt;
  gint16 on_offt;
  guint16 rxPhaset;
  gint16 rxGaint;
  guint16 txPhaset;
  guint16 packLen;
  gint16 txGaint;
  guint32 statust;
  guint8 second_half_packet;
  gint16 a = 5;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  gint16 packs = vend_spec_len;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    statust = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, 4, statust);
    *plen += 4;
    numBeamst = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numBeams, tvb, *plen, 2, numBeamst);
    *plen += 2;
    last_param_success = 0;
    location_broken = 0;
    if_half_broken = 0;
    num_beamst_global = 0;
    num_trx_devices_global = 0;
    num_ants_per_trx_layer_global = 0;
  }
  else
  {
    packs += 6;
  }
  packs -= 17; // length of data - length of "Common Message Header" - sizeof(numBeamst)..
  packLen = 16;
  for (num_Beamst = num_beamst_global; num_Beamst < numBeamst; num_Beamst++)
  {
    for (numTrxDevices = num_trx_devices_global; numTrxDevices < MAX_TRX_DEVICES &&
         packs > 0; numTrxDevices++)
    {
      for (numAntsPerTrxLayer = num_ants_per_trx_layer_global;
           numAntsPerTrxLayer < MAX_ANTS_PER_LAYER && packs > 0; numAntsPerTrxLayer++)
      {
        packLen = 16;
        if(location_broken != 0)
        {
          packLen = get_correct_pack_length_get_beam();
        }
        if( packs < 16)
        {
          packLen = packs;
        }
        ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, packLen,
        "Beam[%d] TrxDevices[%d] AntsPerTrxLayer[%d]",num_Beamst,numTrxDevices,numAntsPerTrxLayer);
        rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
        num_beamst_global = num_Beamst;
        num_trx_devices_global = numTrxDevices;
        num_ants_per_trx_layer_global = numAntsPerTrxLayer;
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 1;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 1 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            beamIdt = 0;
            beamIdt = beamIdt | second_half_packet;
            beamIdt = (beamIdt << 8)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen, 1, beamIdt);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            beamIdt = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen, 2, beamIdt);
            last_param_success = 1;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 2;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 2 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            CodebookIdxt = 0;
            CodebookIdxt = CodebookIdxt | second_half_packet;
            CodebookIdxt = (CodebookIdxt << 8)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, CodebookIdx, tvb, *plen, 1, CodebookIdxt);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            CodebookIdxt = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, CodebookIdx, tvb, *plen, 2, CodebookIdxt);
            last_param_success = 2;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 1 < 0 && packs != 0)
        {
          location_broken = 3;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 1 && (location_broken == 3 || location_broken == 0))
        {
          packs -= 1;
          trxDeviceNumt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, trxDeviceNum, tvb, *plen, 1, trxDeviceNumt);
          last_param_success = 3;
          location_broken = 0;
          *plen += 1;
        }
        if(packs - 1 < 0 && packs != 0)
        {
          location_broken = 4;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 1 && (location_broken == 4 || location_broken == 0))
        {
          packs -= 1;
          antElementt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, antElement, tvb, *plen, 1, antElementt);
          last_param_success = 4;
          location_broken = 0;
          *plen += 1;
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 5;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 5 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            on_offt = 0;
            on_offt = on_offt | second_half_packet;
            on_offt = (on_offt << 8)| (first_half_packet);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, 1, a);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            on_offt = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, 2, a);
            last_param_success = 5;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 6;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 6 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxPhaset = 0;
            rxPhaset = rxPhaset | second_half_packet;
            rxPhaset = (rxPhaset << 8)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen, 1, rxPhaset);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            rxPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen, 2, rxPhaset);
            last_param_success = 6;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 7;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 7 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxGaint = 0;
            rxGaint = rxGaint | second_half_packet;
            rxGaint = (rxGaint << 8)| (first_half_packet);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, 1, a);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            rxGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, 2, a);
            last_param_success = 7;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 8;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }

        if(packs >= 2 && (location_broken == 8 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txPhaset = 0;
            txPhaset = txPhaset | second_half_packet;
            txPhaset = (txPhaset << 8)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen, 1, txPhaset);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            txPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen, 2, txPhaset);
            last_param_success = 8;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 9;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= 2 && (location_broken == 9 || location_broken == 0))
        {
          if(if_half_broken)
          {
            packs -= 1;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txGaint = 0;
            txGaint = txGaint | second_half_packet;
            txGaint = (txGaint << 8)| (first_half_packet);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, 1, a);
            *plen += 1;
            if_half_broken = 0;
            location_broken = 0;
          }
          else
          {
            packs -= 2;
            txGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, 2, a);
            last_param_success = 9;
            location_broken = 0;
            *plen += 2;
          }
        }
        if(packs - 2 < 0 && packs != 0)
        {
          location_broken = 1;
          if_half_broken = 1;
          first_half_packet = tvb_get_guint8(tvb, *plen);
        }
        set_iterators(2);
      }
    }
  }
  location_broken = last_param_success + 1;
  if(location_broken == 10)
  {
    location_broken = 1;
  }
}

static void
dissect_rfapi_msg_data(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, int msg_type, guint32* plen)
{
  proto_item* ti;
  ti = proto_tree_add_protocol_format(tree, proto_rfapi_sdk, tvb, *plen, -1,
    "Message Data (%s)", val_to_str(msg_type, rfapi_msg_header_string, "Unknown"));
  switch (msg_type)
  {
    case RF_SET_BEAM_TABLE_REQ:
      dissect_rf_set_beam_table_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_SLOT_CONFIG_REQ:
      dissect_rf_set_slot_config_req(tvb, pinfo, ti, plen);
      break;
    case RF_TRX_DEVICE_CTRL_REQ:
      dissect_rf_trx_device_ctrl_req(tvb, pinfo, ti, plen);
      break;
    case RF_LOAD_BEAM_REQ:
      dissect_rf_load_beam_req(tvb, pinfo, ti, plen);
      break;
    case RF_ENABLE_REQ:
      dissect_rf_enable_req(tvb, pinfo, ti, plen);
      break;
    case RF_DISABLE_REQ:
      dissect_rf_disable_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_TX_POWER_REQ:
      dissect_rf_set_tx_power_req(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_REQ:
      dissect_rf_config_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_HW_CONFIG_REQ:
      dissect_rf_hw_config_req(tvb, pinfo, ti, plen);
      break;
    case RF_STOP_RSP:
      dissect_rf_stop_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_START_RSP:
      dissect_rf_start_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_HW_CONFIG_RSP:
      dissect_rf_hw_config_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_RSP:
      dissect_rf_config_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_TX_POWER_RSP:
      dissect_rf_set_tx_power_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_DISABLE_RSP:
      dissect_rf_disable_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_SLOT_CONFIG_RSP:
      dissect_rf_set_slot_config_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_TRX_DEVICE_CTRL_RSP:
      dissect_rf_trx_device_ctrl_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_LOAD_BEAM_RSP:
      dissect_rf_load_beam_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_ENABLE_RSP:
      dissect_rf_enable_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_BEAM_TABLE_RSP:
      dissect_rf_set_beam_table_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_BEAM_TABLE_RSP:
      dissect_rf_get_beam_table_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_CAPABILITIES_RSP:
      dissect_rf_get_capabilities_rsp(tvb, pinfo, ti, plen);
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
  guint16 msg_header_type = 0;
  guint32 msg_header_timestamp = 0;
  guint32 len = 0;
  if (tree == NULL) return;
  if (check_col(pinfo->cinfo, COL_PROTOCOL))
    col_set_str(pinfo->cinfo, COL_PROTOCOL, PROTO_TAG_rfapi_sdk);
  ti = proto_tree_add_protocol_format(tree, proto_rfapi_sdk, tvb, len, 11,
    "Common Message Header");
  rfapi_sdk_msg_header_tree = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_header);
  msg_header_type = sci_tvb_get_ntohs(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_type, tvb, len, 2, msg_header_type);
  len += 2;
  vend_spec_len = sci_tvb_get_ntohs(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_ven, tvb, len, 2, vend_spec_len);
  len += 2;
  segment = tvb_get_guint8(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_body, tvb, len, 1, segment);
  len += 1;
  val8 = tvb_get_guint8(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_flag, tvb, len, 1, val8);
  len += 1;
  msg_header_val = tvb_get_guint8(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_sequence, tvb, len, 1, msg_header_val);
  len += 1;
  msg_header_timestamp = sci_tvb_get_ntohl(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_timestamp, tvb, len, 4, msg_header_timestamp);
  len += 4;
  if(has_message_data(msg_header_type))
  {
     dissect_rfapi_msg_data(tvb, pinfo, tree, msg_header_type, &len);
  }
}
