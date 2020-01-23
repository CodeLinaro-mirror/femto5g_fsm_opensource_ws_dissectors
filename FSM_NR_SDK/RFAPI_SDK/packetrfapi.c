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
guint16  num_beamst_global;
guint16  num_beams_set;
guint16  num_beams_get;
guint8   location_broken = 0;
guint8   first_half_packet;
guint8   if_half_broken = 0;
guint8   last_param_success = 0;
guint16  num_trx_devices_global = 0;
guint16  num_ants_per_trx_layer_global = 0;
guint8   numLayersItrWrssi = 0;
guint8   numSlotsItrWbrssi = 0;
guint8   numSymbolsItrWbrssi = 0;
guint8   locationBrokenWbrssi = 0;
guint8   firstHalfPacketWbrssi;
guint8   ifHalfBrokenWbrssi = 0;
guint8   lastParamSuccessWbrssi = 0;
guint8   firstHalfPacketWbrssi;
guint8   numSlotsWbrssiG;
guint16  numBeamsItrLoadBeam = 0;
guint8   locationBrokenLoadBeam = 0;
guint8   lastParamSuccessLoadBeam = 0;
guint8   ifHalfBrokenLoadBeam = 0;
guint16  numSlotsLoadBeamG = 0;
guint8   firstHalfPacketLoadBeam;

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
    { &pathIdRxagc,
    { "pathId", "rfapi_sdk.msg_pathIdRxagc.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &enableRxagc,
    { "enable", "rfapi_sdk.msg_enableRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &forceGainRxagc,
    { "forceGain", "rfapi_sdk.msg_forceGainRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &gainIdxRxagc,
    { "gainIdx", "rfapi_sdk.msg_gainIdxRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &jammerThreshRxagc,
    { "jammerThresh", "rfapi_sdk.msg_jammerThreshRxagc.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &jammerGainStepRxagc,
    { "jammerGainStep", "rfapi_sdk.msg_jammerGainStepRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &jammerHoldoverRxagc,
    { "jammerHoldover", "rfapi_sdk.msg_jammerHoldoverRxagc.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &wbrssiPeakWindowRxagc,
    { "wbrssiPeakWindow", "rfapi_sdk.msg_wbrssiPeakWindowRxagc.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &wbrssiTargetRxagc,
    { "wbrssiTarget", "rfapi_sdk.msg_wbrssiTargetRxagc.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &wbrssiThresholdRxagc,
    { "wbrssiThreshold", "rfapi_sdk.msg_wbrssiThresholdRxagc.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &gainStepRxagc,
    { "gainStep", "rfapi_sdk.msg_gainStepRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numRxPathsRxagc,
    { "numRxPaths", "rfapi_sdk.msg_numRxPathsRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &wbrssiReqIdxWbrssi,
    { "wbrssiReqIdx", "rfapi_sdk.msg_wbrssiReqIdxWbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sfnWbrssi,
    { "sfn", "rfapi_sdk.msg_sfnWbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slotWbrssi,
    { "slot", "rfapi_sdk.msg_slotWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &scsWbrssi,
    { "scs", "rfapi_sdk.msg_scsWbrssi.len_body",
    FT_UINT8, BASE_HEX, VALS(rfapi_scs_freq_string_rssi), 0x0,
    NULL, HFILL } },
    { &numSlotsWbrssi,
    { "numSlots", "rfapi_sdk.msg_numSlotsWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &dataValidWbrssi,
    { "dataValid", "rfapi_sdk.msg_dataValidWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symbRSSIdBFSWbrssi,
    { "symbRSSIdBFS", "rfapi_sdk.msg_symbRSSIdBFSWbrssi.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxGaindBWbrssi,
    { "rxGaindB", "rfapi_sdk.msg_rxGaindBWbrssi.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &tssiReqIdx,
    { "tssiReqIdx", "rfapi_sdk.msg_tssiReqIdxTssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sfnTssi,
    { "sfnTssi", "rfapi_sdk.msg_sfnTssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slotTssi,
    { "slotTssi", "rfapi_sdk.msg_slotTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &scsTssi,
    { "scsTssi", "rfapi_sdk.msg_scsTssi.len_body",
    FT_UINT8, BASE_HEX, VALS(rfapi_scs_freq_string_rssi), 0x0,
    NULL, HFILL } },
    { &chainTypeTssi,
    { "chainTypeTssi", "rfapi_sdk.msg_chainTypeTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &carrierIdTssi,
    { "carrierIdTssi", "rfapi_sdk.msg_carrierIdTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &startSymbolTssi,
    { "startSymbolTssi", "rfapi_sdk.msg_startSymbolTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numSymbolsTssi,
    { "numSymbolsTssi", "rfapi_sdk.msg_numSymbolsTssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &avgTssidBfs,
    { "avgTssidBfs", "rfapi_sdk.msg_avgTssidBfs.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &eirpdBmTssi,
    { "eirpdBmTssi", "rfapi_sdk.msg_eirpdBmTssi.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trpdBmTssi,
    { "trpdBmTssi", "rfapi_sdk.msg_trpdBmTssi.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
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
set_iterators(int id)
{
  if(id == SET_ITERATORS_SET_BEAM_RSP)
  {
    if(num_trx_devices_global != MAX_TRX_DEVICES - 1 &&
       num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
      if_half_broken == NO_PARAM && location_broken == NO_PARAM
      && last_param_success == NUM_PARAMS_SET_BEAM)
    {
      num_ants_per_trx_layer_global= 0;
    }
    if(num_trx_devices_global == MAX_TRX_DEVICES - 1 &&
       num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
       if_half_broken == NO_PARAM && location_broken == NO_PARAM
       && last_param_success == NUM_PARAMS_SET_BEAM)
    {
      num_trx_devices_global = 0;
      num_ants_per_trx_layer_global= 0;
    }
  }
  else if(id == SET_ITERATORS_GET_BEAM_RSP)
  {
    if(num_trx_devices_global != MAX_TRX_DEVICES - 1 &&
       num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
       if_half_broken == NO_PARAM && location_broken == NO_PARAM
       && last_param_success == NUM_PARAMS_GET_BEAM)
    {
      num_ants_per_trx_layer_global= 0;
    }
    if(num_trx_devices_global == MAX_TRX_DEVICES - 1 &&
       num_ants_per_trx_layer_global == MAX_ANTS_PER_LAYER -1 &&
       if_half_broken == NO_PARAM && location_broken == NO_PARAM
       && last_param_success == NUM_PARAMS_GET_BEAM)
    {
      num_trx_devices_global = 0;
      num_ants_per_trx_layer_global= 0;
    }
  }
  else if(id == SET_ITERATORS_GET_WBRSSI_IND)
  {
    if(numSlotsItrWbrssi != numSlotsWbrssiG - 1 &&
       numSymbolsItrWbrssi == NUM_SYMBOLS_PER_SLOT -1 &&
       ifHalfBrokenWbrssi == NO_PARAM && locationBrokenWbrssi == NO_PARAM
       && lastParamSuccessWbrssi == NUM_PARAMS_GET_WBRSSI)
    {
      numSymbolsItrWbrssi= 0;
    }
    if(numSlotsItrWbrssi == numSlotsWbrssiG - 1 &&
       numSymbolsItrWbrssi == NUM_SYMBOLS_PER_SLOT -1 &&
       ifHalfBrokenWbrssi == NO_PARAM && locationBrokenWbrssi == NO_PARAM
       && lastParamSuccessWbrssi == NUM_PARAMS_GET_WBRSSI)
    {
      numSlotsItrWbrssi = 0;
      numSymbolsItrWbrssi= 0;
      numLayersItrWrssi += 1;
    }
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
dissect_rf_rxagc_ctrl_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16    pathIdTemp ;
  guint8     enableTemp ;
  guint8     numRxPathsTemp ;
  guint8     forceGainTemp ;
  guint8     gainIdxTemp ;
  gint16     jammerThreshTemp ;
  guint8     jammerGainStepTemp ;
  guint16    jammerHoldoverTemp ;
  guint8     numRxPathsItr ;
  guint16    wbrssiPeakWindowTemp ;
  gint16     wbrssiTargetTemp ;
  guint16    wbrssiThresholdTemp ;
  guint8     gainStepTemp ;
  gint16     temp  = 0;
  guint8     sizePerIterartion = 0;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc_expand = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numRxPathsTemp = tvb_get_guint8(tvb, *plen);
  sizePerIterartion = sizeof(pathIdTemp) + sizeof(enableTemp)+ sizeof(forceGainTemp) +
                      sizeof(gainIdxTemp) + sizeof(jammerThreshTemp) +
                      sizeof(jammerGainStepTemp) +sizeof(jammerHoldoverTemp) +
                      sizeof(wbrssiPeakWindowTemp) + sizeof(wbrssiThresholdTemp) +
                      sizeof(gainStepTemp) + sizeof(wbrssiTargetTemp);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numRxPathsRxagc, tvb, *plen,
                      sizeof(numRxPathsTemp),numRxPathsTemp);
  *plen += sizeof(numRxPathsTemp);
  for(numRxPathsItr = 0; numRxPathsItr < numRxPathsTemp; numRxPathsItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
                                        sizePerIterartion,"rxPath: %d",numRxPathsItr);
    rfapi_sdk_msg_dsc_expand = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    pathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, pathIdRxagc, tvb, *plen,
                       sizeof(pathIdTemp),pathIdTemp);
    *plen += sizeof(pathIdTemp);
    enableTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, enableRxagc, tvb, *plen,
                       sizeof(enableTemp),enableTemp);
    *plen += sizeof(enableTemp);
    forceGainTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, forceGainRxagc, tvb, *plen,
                       sizeof(forceGainTemp),forceGainTemp);
    *plen += sizeof(forceGainTemp);
    gainIdxTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, gainIdxRxagc, tvb, *plen,
                       sizeof(gainIdxTemp),gainIdxTemp);
    *plen += sizeof(gainIdxTemp);
    jammerThreshTemp = sci_tvb_get_ntohs(tvb, *plen);
    temp = (short)jammerThreshTemp;
    proto_tree_add_int(rfapi_sdk_msg_dsc_expand, jammerThreshRxagc, tvb, *plen,
                       sizeof(jammerThreshTemp), temp);
    *plen += sizeof(jammerThreshTemp);
    jammerGainStepTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, jammerGainStepRxagc, tvb, *plen,
                        sizeof(jammerGainStepTemp), jammerGainStepTemp);
    *plen += sizeof(jammerGainStepTemp);
    jammerHoldoverTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, jammerHoldoverRxagc, tvb, *plen,
                        sizeof(jammerHoldoverTemp), jammerHoldoverTemp);
    *plen += sizeof(jammerHoldoverTemp);
    wbrssiPeakWindowTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, wbrssiPeakWindowRxagc, tvb, *plen,
                        sizeof(wbrssiPeakWindowTemp), wbrssiPeakWindowTemp);
    *plen += sizeof(wbrssiPeakWindowTemp);
    wbrssiTargetTemp = sci_tvb_get_ntohs(tvb, *plen);
    temp = (short)wbrssiTargetTemp;
    proto_tree_add_int(rfapi_sdk_msg_dsc_expand, wbrssiTargetRxagc, tvb, *plen,
                      sizeof(wbrssiTargetTemp), wbrssiTargetTemp);
    *plen += sizeof(wbrssiTargetTemp);
    wbrssiThresholdTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, wbrssiThresholdRxagc, tvb, *plen,
                       sizeof(wbrssiThresholdTemp), wbrssiThresholdTemp);
    *plen += sizeof(wbrssiThresholdTemp);
    gainStepTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, gainStepRxagc, tvb, *plen,
                        sizeof(gainStepTemp), gainStepTemp);
    *plen += sizeof(gainStepTemp);
  }
}

static void
dissect_rf_get_wbrssi_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 wbrssiReqIdxTemp;
  guint8 scsTemp;
  guint16 sfnTemp;
  guint8 slotTemp;
  guint8 numSlotTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  wbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, wbrssiReqIdxWbrssi, tvb, *plen,
                       sizeof(wbrssiReqIdxTemp), wbrssiReqIdxTemp);
  *plen += sizeof(wbrssiReqIdxTemp);
  sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, sfnWbrssi, tvb, *plen,
                      sizeof(sfnTemp), sfnTemp);
  *plen += sizeof(sfnTemp);
  slotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, slotWbrssi, tvb, *plen,
                      sizeof(slotTemp), slotTemp);
  *plen += sizeof(slotTemp);
  scsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, scsWbrssi, tvb, *plen,
                      sizeof(scsTemp), scsTemp);
  *plen += sizeof(scsTemp);
  numSlotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numSlotsWbrssi, tvb, *plen,
                      sizeof(numSlotTemp), numSlotTemp);
  *plen += sizeof(numSlotTemp);
}

static void
dissect_rf_get_tssi_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16   tssiReqIdxTemp;
  guint16   sfnTemp;
  guint8    slotTemp;
  guint8    scsTemp;
  guint8    chainTypeTemp;
  guint8    carrierIdTemp;
  guint8    startSymbolTemp;
  guint16   numSymbolsTemp;

  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  tssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, tssiReqIdx, tvb, *plen,
                       sizeof(tssiReqIdxTemp), tssiReqIdxTemp);
  *plen += sizeof(tssiReqIdxTemp);
  sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, sfnTssi, tvb, *plen,
                      sizeof(sfnTemp), sfnTemp);
  *plen += sizeof(sfnTemp);
  slotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, slotTssi, tvb, *plen,
                      sizeof(slotTemp), slotTemp);
  *plen += sizeof(slotTemp);
  scsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, scsTssi, tvb, *plen,
                      sizeof(scsTemp), scsTemp);
  *plen += sizeof(scsTemp);
  chainTypeTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, chainTypeTssi, tvb, *plen,
                      sizeof(chainTypeTemp), chainTypeTemp);
  *plen += sizeof(chainTypeTemp);
  carrierIdTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, carrierIdTssi, tvb, *plen,
                      sizeof(carrierIdTemp), carrierIdTemp);
  *plen += sizeof(carrierIdTemp);
  startSymbolTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, startSymbolTssi, tvb, *plen,
                      sizeof(startSymbolTemp), startSymbolTemp);
  *plen += sizeof(startSymbolTemp);
  numSymbolsTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numSymbolsTssi, tvb, *plen,
                      sizeof(numSymbolsTemp), numSymbolsTemp);
  *plen += sizeof(numSymbolsTemp);
}

static void
dissect_rf_get_tssi_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32      statusTemp;
  guint16      tssiReqIdxTemp;
  guint16      sfnTemp;
  guint8       slotTemp;
  guint8       scsTemp;
  guint8       chainTypeTemp;
  guint8       carrierIdTemp;
  guint8       startSymbolTemp;
  guint16      numSymbolsTemp;
  gint16       avgTSSIdBfsTemp;
  gint16       eirpdBmTemp;
  gint16       trpdBmTemp;
  proto_item*  ti1;
  gint16       var;
  guint8       numLayerItr;
  proto_tree*  rfapi_sdk_msg_dsc = NULL;
  proto_tree*  rfapi_sdk_msg_dsc1 = NULL;
  guint8       sizePerIteration = 0;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
  tssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, tssiReqIdx, tvb, *plen,
                       sizeof(tssiReqIdxTemp), tssiReqIdxTemp);
  *plen += sizeof(tssiReqIdxTemp);
  sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, sfnTssi, tvb, *plen,
                      sizeof(sfnTemp), sfnTemp);
  *plen += sizeof(sfnTemp);
  slotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, slotTssi, tvb, *plen,
                      sizeof(slotTemp), slotTemp);
  *plen += sizeof(slotTemp);
  scsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, scsTssi, tvb, *plen,
                      sizeof(scsTemp), scsTemp);
  *plen += sizeof(scsTemp);
  chainTypeTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, chainTypeTssi, tvb, *plen,
                      sizeof(chainTypeTemp), chainTypeTemp);
  *plen += sizeof(chainTypeTemp);
  carrierIdTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, carrierIdTssi, tvb, *plen,
                      sizeof(carrierIdTemp), carrierIdTemp);
  *plen += sizeof(carrierIdTemp);
  startSymbolTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, startSymbolTssi, tvb, *plen,
                      sizeof(startSymbolTemp), startSymbolTemp);
  *plen += sizeof(startSymbolTemp);
  numSymbolsTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numSymbolsTssi, tvb, *plen,
                      sizeof(numSymbolsTemp), numSymbolsTemp);
  *plen += sizeof(numSymbolsTemp);
  sizePerIteration = sizeof(avgTSSIdBfsTemp) + sizeof(eirpdBmTemp) +
                     sizeof(trpdBmTemp);
  for (numLayerItr = 0; numLayerItr < MAX_NUM_LAYERS; numLayerItr++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
                                          sizePerIteration,"Layer[%d]",
                                          numLayerItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  avgTSSIdBfsTemp = sci_tvb_get_ntohs(tvb, *plen);
  var = (short)avgTSSIdBfsTemp;
  proto_tree_add_int(rfapi_sdk_msg_dsc1, avgTssidBfs, tvb, *plen, sizeof(avgTSSIdBfsTemp), var);
  *plen += sizeof(avgTSSIdBfsTemp);
  eirpdBmTemp = sci_tvb_get_ntohs(tvb, *plen);
  var = (short)eirpdBmTemp;
  proto_tree_add_int(rfapi_sdk_msg_dsc1, eirpdBmTssi, tvb, *plen, sizeof(eirpdBmTemp), var);
  *plen += sizeof(eirpdBmTemp);
  trpdBmTemp = sci_tvb_get_ntohs(tvb, *plen);
  var = (short)trpdBmTemp;
  proto_tree_add_int(rfapi_sdk_msg_dsc1, trpdBmTssi, tvb, *plen, sizeof(trpdBmTemp), var);
  *plen += sizeof(trpdBmTemp);

  }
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
  guint8 sizePerIteration = 0;
  gint16 a = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numTrxDevicesht = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numTrxDevicesh, tvb, *plen, sizeof(numTrxDevicesht),
                      numTrxDevicesht);
  *plen += sizeof(numTrxDevicesht);
  numAntsPerTrxLayerht = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntsPerTrxLayerh, tvb, *plen,
                      sizeof(numAntsPerTrxLayerht), numAntsPerTrxLayerht);
  *plen += sizeof(numAntsPerTrxLayerht);
  maxNumBeamsPerLayert = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxNumBeamsPerLayer, tvb, *plen,
                      sizeof(maxNumBeamsPerLayert), maxNumBeamsPerLayert);
  *plen += sizeof(maxNumBeamsPerLayert);
  maxBeamsPerTrxDeviceLayert = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxBeamsPerTrxDeviceLayer, tvb, *plen,
                      sizeof(maxBeamsPerTrxDeviceLayert),
                      maxBeamsPerTrxDeviceLayert);
  *plen += sizeof(maxBeamsPerTrxDeviceLayert);
  numRfPathst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numRfPaths, tvb, *plen, sizeof(numRfPathst), numRfPathst);
  *plen += sizeof(numRfPathst);
  numBandst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numBands, tvb, *plen, sizeof(numBandst), numBandst);
  *plen += sizeof(numBandst);
  sizePerIteration = sizeof(bandt)  + sizeof(minTxPowert) + sizeof(maxTxPowert) +
                     sizeof(minFreqt) + sizeof(maxFreqt) + sizeof(minRxGaint) +
                     sizeof(maxRxGaint);

  for (num_Bandst = 0; num_Bandst < numBandst; num_Bandst++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                         tvb, *plen, sizePerIteration,
                                         "Band[%d]", num_Bandst);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    bandt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, band, tvb, *plen, sizeof(bandt), bandt);
    *plen += sizeof(bandt);
    minTxPowert =sci_tvb_get_ntohs(tvb, *plen);
    a = (short)minTxPowert;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, minTxPower, tvb, *plen, sizeof(minTxPowert), a);
    *plen += sizeof(minTxPowert);
    maxTxPowert = sci_tvb_get_ntohs(tvb, *plen);
    a = (short)maxTxPowert;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, maxTxPower, tvb, *plen, sizeof(maxTxPowert), a);
    *plen += sizeof(maxTxPowert);
    minFreqt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, minFreq, tvb, *plen, sizeof(minFreqt), minFreqt);
    *plen += sizeof(minFreqt);
    maxFreqt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, maxFreq, tvb, *plen, sizeof(maxFreqt), maxFreqt);
    *plen += sizeof(maxFreqt);
    minRxGaint = sci_tvb_get_ntohs(tvb, *plen);
    a = (short)minRxGaint;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, minRxGain, tvb, *plen, sizeof(minRxGaint), a);
    *plen += sizeof(minRxGaint);
    maxRxGaint = sci_tvb_get_ntohs(tvb, *plen);
    a = (short)maxRxGaint;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, maxRxGain, tvb, *plen, sizeof(maxRxGaint), a);
    *plen += sizeof(maxRxGaint);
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

static guint16
get_correct_pack_length_load_beam()
{
  /*packet_size_till_ith_from_last is the sum of size of elements in LoadBeam
  starting from last element to ith element*/
  guint16 packet_size_till_ith_from_last[3] ={0,4,2};
  guint16 sum = 0;
  sum += packet_size_till_ith_from_last[locationBrokenLoadBeam];
  if(ifHalfBrokenLoadBeam)
  {
    sum -= 1;
  }
  return sum;
}

static void
dissect_rf_load_beam_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16  numBeamsTemp;
  guint16  numBeamsItr;
  guint16  newBeamIdTemp;
  guint16  oldBeamIdTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti;
  guint16 packLen;
  guint8 second_half_packet;
  gint16 packs = vend_spec_len;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    numBeamsTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numBeams, tvb, *plen,
                        sizeof(numBeamsTemp), numBeamsTemp);
    *plen += sizeof(numBeamsTemp);
    numBeamsItrLoadBeam = 0;
    locationBrokenLoadBeam = NO_PARAM;
    lastParamSuccessLoadBeam = NO_PARAM;
    ifHalfBrokenLoadBeam = NO_PARAM;
    numSlotsLoadBeamG = numBeamsTemp;
  }
  else
  {
    packs += sizeof(numBeamsTemp);
  }
  packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(numBeamsTemp);
  packLen = sizeof(newBeamIdTemp)+sizeof(oldBeamIdTemp);
  for (numBeamsItr = numBeamsItrLoadBeam; numBeamsItr < numSlotsLoadBeamG; numBeamsItr++)
  {
    numBeamsItrLoadBeam = numBeamsItr;
    packLen = sizeof(newBeamIdTemp)+sizeof(oldBeamIdTemp);
    if(locationBrokenLoadBeam != NO_PARAM)
    {
      packLen = get_correct_pack_length_load_beam();
    }
    if( packs < (sizeof(newBeamIdTemp)+sizeof(oldBeamIdTemp)))
    {
      packLen = packs;
    }
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, packLen,
    "Beam[%d]", numBeamsItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    if(packs < sizeof(newBeamIdTemp) && packs != 0)
    {
      locationBrokenLoadBeam = FIRST_PARAM;
      ifHalfBrokenLoadBeam = PARAM_IS_BROKEN;
      firstHalfPacketLoadBeam = tvb_get_guint8(tvb, *plen);
      return ;
    }
    if(packs >= sizeof(newBeamIdTemp) && (locationBrokenLoadBeam == FIRST_PARAM ||
    locationBrokenLoadBeam == NO_PARAM))
    {
      if(ifHalfBrokenLoadBeam)
      {
        packs -= sizeof(newBeamIdTemp)/2;
        second_half_packet = tvb_get_guint8(tvb, *plen);
        newBeamIdTemp = 0;
        newBeamIdTemp = newBeamIdTemp | second_half_packet;
        newBeamIdTemp = (newBeamIdTemp << SECOND_HALF_PACKET_BITS)|(firstHalfPacketLoadBeam);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, newBeamId, tvb, *plen,
                          sizeof(newBeamIdTemp)/2, newBeamIdTemp);
        *plen += sizeof(newBeamIdTemp)/2;
        ifHalfBrokenLoadBeam = NO_PARAM;
        locationBrokenLoadBeam = NO_PARAM;
      }
      else
      {
        packs -= sizeof(newBeamIdTemp);
        newBeamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, newBeamId, tvb, *plen,
                           sizeof(newBeamIdTemp), newBeamIdTemp);
        *plen += sizeof(newBeamIdTemp);
        lastParamSuccessLoadBeam = FIRST_PARAM;
        locationBrokenLoadBeam = NO_PARAM;
      }
    }
    if(packs < sizeof(oldBeamIdTemp) && packs != 0)
    {
      locationBrokenLoadBeam = SECOND_PARAM;
      ifHalfBrokenLoadBeam = PARAM_IS_BROKEN;
      firstHalfPacketLoadBeam = tvb_get_guint8(tvb, *plen);
      return ;
    }
    if(packs >= sizeof(oldBeamIdTemp) && (locationBrokenLoadBeam == SECOND_PARAM ||
    locationBrokenLoadBeam == NO_PARAM))
    {
      if(ifHalfBrokenLoadBeam)
      {
        packs -= sizeof(oldBeamIdTemp)/2;
        second_half_packet = tvb_get_guint8(tvb, *plen);
        oldBeamIdTemp = 0;
        oldBeamIdTemp = oldBeamIdTemp | second_half_packet;
        oldBeamIdTemp = (oldBeamIdTemp << SECOND_HALF_PACKET_BITS)|(firstHalfPacketLoadBeam);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, oldBeamId, tvb, *plen,
                          sizeof(oldBeamIdTemp)/2, oldBeamIdTemp);
        *plen += sizeof(oldBeamIdTemp)/2;
        ifHalfBrokenLoadBeam = NO_PARAM;
        locationBrokenLoadBeam = NO_PARAM;
      }
      else
      {
        packs -= sizeof(oldBeamIdTemp);
        oldBeamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, oldBeamId, tvb, *plen,
                           sizeof(oldBeamIdTemp), oldBeamIdTemp);
        *plen += sizeof(oldBeamIdTemp);
        lastParamSuccessLoadBeam = SECOND_PARAM;
        locationBrokenLoadBeam = NO_PARAM;
      }
    }
  }
  locationBrokenLoadBeam = lastParamSuccessLoadBeam + 1;
  if(locationBrokenLoadBeam == SECOND_PARAM + 1)
  {
    locationBrokenLoadBeam = FIRST_PARAM;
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
  proto_tree_add_uint(rfapi_sdk_msg_dsc, trxDeviceNum, tvb, *plen,
                      sizeof(trxDeviceNumt), trxDeviceNumt);
  *plen += sizeof(trxDeviceNumt);
  powerOnt = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, powerOn, tvb, *plen, sizeof(powerOnt), powerOnt);
  *plen += sizeof(powerOnt);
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
  proto_tree_add_uint(rfapi_sdk_msg_dsc, tddSlotMaskTx, tvb, *plen, sizeof(tddSlotMaskt),
                      tddSlotMaskt);
  *plen += sizeof(tddSlotMaskt);
  tddSlotMaskt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, tddSlotMaskRx, tvb, *plen, sizeof(tddSlotMaskt),
                      tddSlotMaskt);
  *plen += sizeof(tddSlotMaskt);
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
                                       sizeof(exectime1),"execTimeTx: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen,
                      sizeof(subframet), systemframet);
  subframet = bitExtracted(frameT,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
  *plen += sizeof(subframet);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, sizeof(subframet),
                      subframet);
  *plen += sizeof(subframet);
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, sizeof(slott), slott);
  *plen += sizeof(slott);
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, sizeof(scst), scst);
  *plen += sizeof(scst);
  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                       *plen, sizeof(exectime1),
                                       "execTimeRx: %d",exectime1);
  rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
  frameT = sci_tvb_get_ntohs(tvb, *plen);
  systemframet = bitExtracted(frameT,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen,
                      sizeof(subframet), systemframet);
  subframet = bitExtracted(frameT,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
  *plen += sizeof(subframet);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, sizeof(subframet),
                      subframet);
  *plen += sizeof(subframet);
  slott = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, sizeof(slott), slott);
  *plen += sizeof(slott);
  scst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, sizeof(scst), scst);
  *plen += sizeof(scst);
  numLayerst = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numLayers, tvb, *plen, sizeof(numLayerst),
                      numLayerst);
  *plen += sizeof(numLayerst);
  for (num_Layerst = 0; num_Layerst < numLayerst; num_Layerst++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
          SIZE_OF_DATA_PER_LAYER, "Layer[%d]",num_Layerst);
    rfapi_sdk_msg_dsc21 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    layerNumt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc21, layerNum, tvb, *plen, sizeof(layerNumt), layerNumt);
    *plen += sizeof(layerNumt);
    beamSwitchMaskt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc21, beamSwitchMaskTx, tvb, *plen,
                        sizeof(beamSwitchMaskt), beamSwitchMaskt);
    *plen += sizeof(beamSwitchMaskt);
    beamSwitchMaskt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc21, beamSwitchMaskRx, tvb, *plen,
                        sizeof(beamSwitchMaskt), beamSwitchMaskt);
    *plen += sizeof(beamSwitchMaskt);
    for (num_Symbols = 0; num_Symbols < NUM_SYMBOLS_PER_SLOT; num_Symbols++)
    {
      ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc21, proto_rfapi_sdk, tvb, *plen,
            SIZE_OF_DATA_PER_SLOT,"symbol[%d]",num_Symbols);
      rfapi_sdk_msg_dsc22 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree1);
      beamIdt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc22, beamIdTx, tvb, *plen, sizeof(beamIdt), beamIdt);
      *plen += sizeof(beamIdt);
      beamIdt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc22, beamIdRx, tvb, *plen, sizeof(beamIdt), beamIdt);
      *plen += sizeof(beamIdt);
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
  gint16 a = 0;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  gint16 packs = vend_spec_len;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    num_beams_set = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numBeams, tvb, *plen, sizeof(num_beams_set),
                        num_beams_set);
    *plen += sizeof(num_beams_set);
    num_beamst_global = 0;
    last_param_success = NO_PARAM;
    location_broken = NO_PARAM;
    if_half_broken = NO_PARAM;
    num_trx_devices_global = 0;
    num_ants_per_trx_layer_global = 0;
  }
  else
  {
    packs += sizeof(num_beams_set);
  }
  packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(num_beams_set);
  packLen = SIZE_PER_ITR_SET_BEAM_REQ;
  for (num_Beamst = num_beamst_global; num_Beamst < num_beams_set; num_Beamst++)
  {
    for (numTrxDevices = num_trx_devices_global; numTrxDevices < MAX_TRX_DEVICES && packs > 0;
        numTrxDevices++)
    {
      for (numAntsPerTrxLayer = num_ants_per_trx_layer_global;
           numAntsPerTrxLayer < MAX_ANTS_PER_LAYER && packs > 0; numAntsPerTrxLayer++)
      {
        packLen = SIZE_PER_ITR_SET_BEAM_REQ;
        if(location_broken != NO_PARAM)
        {
          packLen = get_correct_pack_length_set_beam();
        }
        if( packs < SIZE_PER_ITR_SET_BEAM_REQ)
        {
          packLen = packs;
        }
        ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                             tvb, *plen, packLen,"Beam[%d] TrxDevices[%d]"
                                             " AntsPerTrxLayer[%d]",num_Beamst,numTrxDevices
                                             ,numAntsPerTrxLayer);
        rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
        num_beamst_global = num_Beamst;
        num_trx_devices_global = numTrxDevices;
        num_ants_per_trx_layer_global = numAntsPerTrxLayer;
        if(packs - (gint16)sizeof(beamIdt) < 0 && packs != 0)
        {
          location_broken = FIRST_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(beamIdt) && (location_broken == FIRST_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(beamIdt)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            beamIdt = 0;
            beamIdt = beamIdt | second_half_packet;
            beamIdt = (beamIdt << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen, sizeof(beamIdt)/2,
                                beamIdt);
            *plen += sizeof(beamIdt)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(beamIdt);
            beamIdt = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen, sizeof(beamIdt),
                                beamIdt);
            last_param_success = FIRST_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(beamIdt);
          }
        }
        if(packs - (gint16)sizeof(trxDeviceNumt) < 0 && packs != 0)
        {
          location_broken = SECOND_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(trxDeviceNumt) && (location_broken == SECOND_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(trxDeviceNumt);
          trxDeviceNumt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, trxDeviceNum, tvb, *plen, sizeof(trxDeviceNumt),
                              trxDeviceNumt);
          last_param_success = SECOND_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(trxDeviceNumt);
        }
        if(packs - (gint16)sizeof(antElementt) < 0 && packs != 0)
        {
          location_broken = THIRD_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(antElementt) && (location_broken == THIRD_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(antElementt);
          antElementt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, antElement, tvb, *plen, sizeof(antElementt),
                              antElementt);
          last_param_success = THIRD_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(antElementt);
        }
        if(packs - (gint16)sizeof(on_offt) < 0 && packs != 0)
        {
          location_broken = FOURTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(on_offt) && (location_broken == FOURTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(on_offt)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            on_offt = 0;
            on_offt = on_offt | second_half_packet;
            on_offt = (on_offt << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, sizeof(on_offt)/2, a);
            *plen += sizeof(on_offt)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(on_offt);
            on_offt = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, sizeof(on_offt), a);
            last_param_success = FOURTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(on_offt);
          }
        }
        if(packs - (gint16)sizeof(rxPhaset) < 0 && packs != 0)
        {
          location_broken = FIFTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxPhaset) && (location_broken == FIFTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxPhaset)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxPhaset = 0;
            rxPhaset = rxPhaset | second_half_packet;
            rxPhaset = (rxPhaset << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen, sizeof(rxPhaset)/2,
                                rxPhaset);
            *plen += sizeof(rxPhaset)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxPhaset);
            rxPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen, sizeof(rxPhaset),
                                rxPhaset);
            last_param_success = FIFTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxPhaset);
          }
        }
        if(packs - (gint16)sizeof(rxGaint) < 0 && packs != 0)
        {
          location_broken = SIXTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxGaint) && (location_broken == SIXTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxGaint)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxGaint = 0;
            rxGaint = rxGaint | second_half_packet;
            rxGaint = (rxGaint << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, sizeof(rxGaint)/2, a);
            *plen += sizeof(rxGaint)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxGaint);
            rxGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, sizeof(rxGaint), a);
            last_param_success = SIXTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxGaint);
          }
        }

        if(packs - (gint16)sizeof(txPhaset) < 0 && packs != 0)
        {
          location_broken = SEVENTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(txPhaset) && (location_broken == SEVENTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txPhaset)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txPhaset = 0;
            txPhaset = txPhaset | second_half_packet;
            txPhaset = (txPhaset << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen, sizeof(txPhaset)/2,
                                txPhaset);
            *plen += sizeof(txPhaset)/2;
            location_broken = NO_PARAM;
            if_half_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txPhaset);
            txPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen, sizeof(txPhaset),
                                txPhaset);
            last_param_success = SEVENTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txPhaset);
          }
        }
        if(packs - (gint16)sizeof(txGaint) < 0 && packs != 0)
        {
          location_broken = EIGHTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(txGaint) && (location_broken == EIGHTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txGaint)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txGaint = 0;
            txGaint = txGaint | second_half_packet;
            txGaint = (txGaint << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, sizeof(txGaint)/2, a);
            *plen += sizeof(txGaint)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txGaint);
            txGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, sizeof(txGaint), a);
            last_param_success = EIGHTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txGaint);
          }
        }
        if(packs - (gint16)sizeof(beamIdt) < 0 && packs != 0)
        {
          location_broken = FIRST_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
        }
        if(num_trx_devices_global != MAX_TRX_DEVICES - 1 && packs == 0 &&
          num_ants_per_trx_layer_global != MAX_ANTS_PER_LAYER -1 &&
          if_half_broken == NO_PARAM && location_broken == NO_PARAM
          && last_param_success == NUM_PARAMS_SET_BEAM)
        {
          num_ants_per_trx_layer_global += 1;
        }
        else
        {
          set_iterators(SET_ITERATORS_SET_BEAM_RSP);
        }
      }
    }
  }
  location_broken = last_param_success + 1;
  if(location_broken == NUM_PARAMS_SET_BEAM + 1)
  {
    location_broken = FIRST_PARAM;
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
dissect_rf_rxagc_ctrl_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_get_wbrssi_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_get_tssi_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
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
dissect_rf_hw_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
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
dissect_rf_set_slot_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_trx_device_ctrl_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_load_beam_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_set_beam_table_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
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
  gint16 a = 0;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  gint16 packs = vend_spec_len;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    statust = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statust), statust);
    *plen += sizeof(statust);
    num_beams_get = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numBeams, tvb, *plen, sizeof(num_beams_get),
                        num_beams_get);
    *plen += sizeof(num_beams_get);
    last_param_success = NO_PARAM;
    location_broken = NO_PARAM;
    if_half_broken = NO_PARAM;
    num_beamst_global = 0;
    num_trx_devices_global = 0;
    num_ants_per_trx_layer_global = 0;
  }
  else
  {
    packs += sizeof(statust) + sizeof(num_beams_get);
  }
  packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(statust) - sizeof(num_beams_get);
  packLen = SIZE_PER_ITR_GET_BEAM_RSP;
  for (num_Beamst = num_beamst_global; num_Beamst < num_beams_get; num_Beamst++)
  {
    for (numTrxDevices = num_trx_devices_global; numTrxDevices < MAX_TRX_DEVICES &&
         packs > 0; numTrxDevices++)
    {
      for (numAntsPerTrxLayer = num_ants_per_trx_layer_global;
           numAntsPerTrxLayer < MAX_ANTS_PER_LAYER && packs > 0; numAntsPerTrxLayer++)
      {
        packLen = SIZE_PER_ITR_GET_BEAM_RSP;
        if(location_broken != NO_PARAM)
        {
          packLen = get_correct_pack_length_get_beam();
        }
        if( packs < SIZE_PER_ITR_GET_BEAM_RSP)
        {
          packLen = packs;
        }
        ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
        tvb, *plen, packLen,"Beam[%d] TrxDevice[%d] AntsPerTrxLayer[%d]",num_Beamst
        ,numTrxDevices,numAntsPerTrxLayer);
        rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
        num_beamst_global = num_Beamst;
        num_trx_devices_global = numTrxDevices;
        num_ants_per_trx_layer_global = numAntsPerTrxLayer;
        if(packs - (gint16)sizeof(beamIdt) < 0 && packs != 0)
        {
          location_broken = FIRST_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(beamIdt) && (location_broken == FIRST_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(beamIdt)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            beamIdt = 0;
            beamIdt = beamIdt | second_half_packet;
            beamIdt = (beamIdt << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen,
                                sizeof(beamIdt)/2, beamIdt);
            *plen += sizeof(beamIdt)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(beamIdt);
            beamIdt = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, beamId, tvb, *plen,
                                sizeof(beamIdt), beamIdt);
            last_param_success = FIRST_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(beamIdt);
          }
        }
        if(packs - (gint16)sizeof(CodebookIdxt) < 0 && packs != 0)
        {
          location_broken = SECOND_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(CodebookIdxt) && (location_broken == SECOND_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(CodebookIdxt)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            CodebookIdxt = 0;
            CodebookIdxt = CodebookIdxt | second_half_packet;
            CodebookIdxt = (CodebookIdxt << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, CodebookIdx, tvb, *plen,
                                sizeof(CodebookIdxt)/2, CodebookIdxt);
            *plen += sizeof(CodebookIdxt)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(CodebookIdxt);
            CodebookIdxt = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, CodebookIdx, tvb, *plen,
                                sizeof(CodebookIdxt), CodebookIdxt);
            last_param_success = SECOND_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(CodebookIdxt);
          }
        }
        if(packs - sizeof(trxDeviceNumt) < 0 && packs != 0)
        {
          location_broken = THIRD_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(trxDeviceNumt) && (location_broken == THIRD_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(trxDeviceNumt);
          trxDeviceNumt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, trxDeviceNum, tvb, *plen,
                              sizeof(trxDeviceNumt), trxDeviceNumt);
          last_param_success = THIRD_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(trxDeviceNumt);
        }
        if(packs - (gint16)sizeof(antElementt) < 0 && packs != 0)
        {
          location_broken = FOURTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(antElementt) && (location_broken == FOURTH_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(antElementt);
          antElementt = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc20, antElement, tvb, *plen,
                              sizeof(antElementt), antElementt);
          last_param_success = FOURTH_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(antElementt);
        }
        if(packs - (gint16)sizeof(on_offt) < 0 && packs != 0)
        {
          location_broken = FIFTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(on_offt) && (location_broken == FIFTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(on_offt)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            on_offt = 0;
            on_offt = on_offt | second_half_packet;
            on_offt = (on_offt << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, sizeof(on_offt)/2, a);
            *plen += sizeof(on_offt)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(on_offt);
            on_offt = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)on_offt;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, on_off, tvb, *plen, sizeof(on_offt), a);
            last_param_success = FIFTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(on_offt);
          }
        }
        if(packs - (gint16)sizeof(rxPhaset) < 0 && packs != 0)
        {
          location_broken = SIXTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxPhaset) && (location_broken == SIXTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxPhaset)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxPhaset = 0;
            rxPhaset = rxPhaset | second_half_packet;
            rxPhaset = (rxPhaset << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen,
                                sizeof(rxPhaset)/2, rxPhaset);
            *plen += sizeof(rxPhaset)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxPhaset);
            rxPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, rxPhase, tvb, *plen,
                                sizeof(rxPhaset), rxPhaset);
            last_param_success = SIXTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxPhaset);
          }
        }
        if(packs - (gint16)sizeof(rxGaint) < 0 && packs != 0)
        {
          location_broken = SEVENTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxGaint) && (location_broken == SEVENTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxGaint)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxGaint = 0;
            rxGaint = rxGaint | second_half_packet;
            rxGaint = (rxGaint << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, sizeof(rxGaint)/2, a);
            *plen += sizeof(rxGaint)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxGaint);
            rxGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGain, tvb, *plen, sizeof(rxGaint), a);
            last_param_success = SEVENTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxGaint);
          }
        }
        if(packs - (gint16)sizeof(txPhaset) < 0 && packs != 0)
        {
          location_broken = EIGHTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }

        if(packs >= sizeof(txPhaset) && (location_broken == EIGHTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txPhaset)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txPhaset = 0;
            txPhaset = txPhaset | second_half_packet;
            txPhaset = (txPhaset << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen,
                                sizeof(txPhaset)/2, txPhaset);
            *plen += sizeof(txPhaset)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txPhaset);
            txPhaset = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc20, txPhase, tvb, *plen,
                                sizeof(txPhaset), txPhaset);
            last_param_success = EIGHTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txPhaset);
          }
        }
        if(packs - (gint16)sizeof(txGaint) < 0 && packs != 0)
        {
          location_broken = NINETH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(txGaint) && (location_broken == NINETH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txGaint)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txGaint = 0;
            txGaint = txGaint | second_half_packet;
            txGaint = (txGaint << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, sizeof(txGaint)/2, a);
            *plen += sizeof(txGaint)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txGaint);
            txGaint = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)txGaint;
            proto_tree_add_int(rfapi_sdk_msg_dsc20, txGain, tvb, *plen, sizeof(txGaint), a);
            last_param_success = NINETH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txGaint);
          }
        }
        if(packs - (gint16)sizeof(beamIdt) < 0 && packs != 0)
        {
          location_broken = FIRST_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
        }
        if(num_trx_devices_global != MAX_TRX_DEVICES - 1 && packs == 0 &&
           num_ants_per_trx_layer_global != MAX_ANTS_PER_LAYER -1 &&
           if_half_broken == NO_PARAM && location_broken == NO_PARAM && last_param_success
           == NUM_PARAMS_GET_BEAM)
        {
          num_ants_per_trx_layer_global += 1;
        }
        else
        {
          set_iterators(SET_ITERATORS_GET_BEAM_RSP);
        }
      }
    }
  }
  location_broken = last_param_success + 1;
  if(location_broken == NUM_PARAMS_GET_BEAM + 1)
  {
    location_broken = FIRST_PARAM;
  }
}

static guint16
get_correct_pack_length_rssi()
{
  /*packet_size_till_ith_from_last is the sum of size of elements in RSSI ind
  starting from last element to ith element*/
  guint16 packet_size_till_ith_from_last[4] ={0,5,4,2};
  guint16 sum = 0;
  sum += packet_size_till_ith_from_last[locationBrokenWbrssi];
  if(ifHalfBrokenWbrssi)
  {
    sum -= 1;
  }
  return sum;
}

static void
dissect_rf_get_wbrssi_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  guint16  wbrssiReqIdxTemp;
  guint8   scsTemp;
  guint16  sfnTemp;
  guint8   slotTemp;
  guint8   numSlotsTemp;
  guint8   numLayersItr;
  guint8   numSlotsItr;
  guint8   numSymbolsItr;
  guint8   dataValidTemp;
  gint16   symbRSSIdBFSTemp;
  gint16   rxGaindBTemp;
  gint16   a = 0;
  guint8 second_half_packet;
  guint16 packLen;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  gint16 packs = vend_spec_len;
  gint16 sizeOfDataBeforeLoop;
  sizeOfDataBeforeLoop = sizeof(statusTemp) + sizeof(wbrssiReqIdxTemp) +
                         sizeof(sfnTemp) + sizeof(slotTemp) + sizeof(scsTemp)
                         + sizeof(numSlotsTemp);
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);
    wbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, wbrssiReqIdxWbrssi, tvb, *plen,
                        sizeof(wbrssiReqIdxTemp), wbrssiReqIdxTemp);
    *plen += sizeof(wbrssiReqIdxTemp);
    sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, sfnWbrssi, tvb, *plen,
                        sizeof(sfnTemp), sfnTemp);
    *plen += sizeof(sfnTemp);
    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, slotWbrssi, tvb, *plen,
                        sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);
    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, scsWbrssi, tvb, *plen,
                        sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);
    numSlotsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numSlotsWbrssi, tvb, *plen,
                        sizeof(numSlotsTemp), numSlotsTemp);
    *plen += sizeof(numSlotsTemp);
    numLayersItrWrssi = 0;
    numSlotsItrWbrssi = 0;
    numSymbolsItrWbrssi = 0;
    locationBrokenWbrssi = NO_PARAM;
    lastParamSuccessWbrssi = NO_PARAM;
    ifHalfBrokenWbrssi = NO_PARAM;
    numSlotsWbrssiG = numSlotsTemp;
  }
  else
  {
    packs += sizeOfDataBeforeLoop;
  }
  packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeOfDataBeforeLoop;
  packLen = sizeof(dataValidTemp)+sizeof(symbRSSIdBFSTemp)+sizeof(rxGaindBTemp);
  for(numLayersItr = numLayersItrWrssi; numLayersItr < MAX_NUM_LAYERS;numLayersItr++)
  {
    for(numSlotsItr = numSlotsItrWbrssi; numSlotsItr < numSlotsWbrssiG && packs > 0;
        numSlotsItr++)
    {
      for(numSymbolsItr = numSymbolsItrWbrssi; numSymbolsItr < NUM_SYMBOLS_PER_SLOT &&
          packs > 0; numSymbolsItr++)
      {
        numLayersItrWrssi = numLayersItr;
        numSlotsItrWbrssi = numSlotsItr;
        numSymbolsItrWbrssi = numSymbolsItr;
        packLen = sizeof(dataValidTemp)+sizeof(symbRSSIdBFSTemp)+sizeof(rxGaindBTemp);
        if(locationBrokenWbrssi != NO_PARAM)
        {
          packLen = get_correct_pack_length_rssi();
        }
        if( packs < (sizeof(dataValidTemp)+sizeof(symbRSSIdBFSTemp)+sizeof(rxGaindBTemp)))
        {
          packLen = packs;
        }
        ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen, packLen,
        "Layer[%d] Slot[%d] Symbol[%d]",numLayersItr,numSlotsItr,numSymbolsItr);
        rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
        if(packs < sizeof(dataValidTemp) && packs != 0)
        {
          locationBrokenWbrssi = FIRST_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(dataValidTemp) && (locationBrokenWbrssi == FIRST_PARAM ||
           locationBrokenWbrssi == 0))
        {
            packs -= sizeof(dataValidTemp);
            dataValidTemp = tvb_get_guint8(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, dataValidWbrssi, tvb, *plen,
                                sizeof(dataValidTemp), dataValidTemp);
            *plen += sizeof(dataValidTemp);
            lastParamSuccessWbrssi = FIRST_PARAM;
            locationBrokenWbrssi = NO_PARAM;
        }
        if(packs < sizeof(symbRSSIdBFSTemp) && packs != 0)
        {
          locationBrokenWbrssi = SECOND_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(symbRSSIdBFSTemp) && (locationBrokenWbrssi == SECOND_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          if(ifHalfBrokenWbrssi)
          {
            packs -= sizeof(symbRSSIdBFSTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            symbRSSIdBFSTemp = 0;
            symbRSSIdBFSTemp = symbRSSIdBFSTemp | second_half_packet;
            symbRSSIdBFSTemp = (symbRSSIdBFSTemp << SECOND_HALF_PACKET_BITS)
                                | (firstHalfPacketWbrssi);
            a = (short)symbRSSIdBFSTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, symbRSSIdBFSWbrssi, tvb, *plen,
                               sizeof(symbRSSIdBFSTemp)/2, a);
            *plen += sizeof(symbRSSIdBFSTemp)/2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(symbRSSIdBFSTemp);
            symbRSSIdBFSTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)symbRSSIdBFSTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, symbRSSIdBFSWbrssi, tvb, *plen,
                               sizeof(symbRSSIdBFSTemp), a);
            *plen += sizeof(symbRSSIdBFSTemp);
            lastParamSuccessWbrssi = SECOND_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
        }
        if(packs < sizeof(rxGaindBTemp) && packs != 0)
        {
          locationBrokenWbrssi = THIRD_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxGaindBTemp) && (locationBrokenWbrssi == THIRD_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          if(ifHalfBrokenWbrssi)
          {
            packs -= sizeof(rxGaindBTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxGaindBTemp = 0;
            rxGaindBTemp = rxGaindBTemp | second_half_packet;
            rxGaindBTemp = (rxGaindBTemp << SECOND_HALF_PACKET_BITS)
                            | (firstHalfPacketWbrssi);
            a = (short)rxGaindBTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, rxGaindBWbrssi, tvb, *plen,
                               sizeof(rxGaindBTemp)/2, a);
            *plen += sizeof(rxGaindBTemp)/2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxGaindBTemp);
            rxGaindBTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxGaindBTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, rxGaindBWbrssi, tvb, *plen,
                               sizeof(rxGaindBTemp), a);
            *plen += sizeof(rxGaindBTemp);
            lastParamSuccessWbrssi = THIRD_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
        }
        set_iterators(SET_ITERATORS_GET_WBRSSI_IND);
      }
    }
  }
  locationBrokenWbrssi = lastParamSuccessWbrssi + 1;
  if(locationBrokenWbrssi == NUM_PARAMS_GET_WBRSSI + 1)
  {
    locationBrokenWbrssi = FIRST_PARAM;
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
    case RF_RXAGC_CTRL_REQ:
      dissect_rf_rxagc_ctrl_req(tvb, pinfo, ti, plen);
      break;
    case RF_RXAGC_CTRL_RSP:
      dissect_rf_rxagc_ctrl_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_WBRSSI_REQ:
      dissect_rf_get_wbrssi_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_WBRSSI_RSP:
      dissect_rf_get_wbrssi_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_WBRSSI_IND:
      dissect_rf_get_wbrssi_ind(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TSSI_REQ:
      dissect_rf_get_tssi_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TSSI_RSP:
      dissect_rf_get_tssi_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TSSI_IND:
      dissect_rf_get_tssi_ind(tvb, pinfo, ti, plen);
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
  val8 = tvb_get_guint8(tvb, len);
  proto_tree_add_uint(rfapi_sdk_msg_header_tree, hf_rfapi_sdk_msg_header_len_flag, tvb, len,
                      sizeof(val8), val8);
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
