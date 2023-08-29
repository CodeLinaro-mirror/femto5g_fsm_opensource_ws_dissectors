/* packetrfapi.c
* Copyright (c) 2019-2020 The Linux Foundation. All rights reserved.
* Copyright (c) 2023 Qualcomm Innovation Center, Inc. All rights reserved.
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
guint8   regDataFetchTypeGlobal;
guint8   numLayersGetRegDataGlobal;
guint8   numCodebookEntriesGetRegDataGlobal;
guint8   numTrxDevicesGetRegDataGlobal;
guint8   locationBrokenGetRegData = 0;
guint8   lastParamSuccessGetRegData = 0;
guint8   ifHalfBrokenGetRegData = 0;
guint8   firstHalfPacketGetRegData = 0;
guint8   numTrxDevicesItrRegData = 1;
guint8   numCodebookEntriesItrRegData = 1;
guint8   numLayersItrRegData = 1;
guint8   numLayersItrTxPower = 0;
guint8   numTrxDevicesItrTxPower = 0;
guint8   locationBrokenTxPower = 0;
guint8   ifHalfBrokenTxPower = 0;
guint8   lastParamSuccessTxPower = 0;
guint8   firstHalfPacketTxPower;

guint8   numAntModulesGlobalItr;
guint8   numAntModulesGlobal;
guint16  numBeamsGlobalItr;
guint16  numBeamsGlobal;
guint8   numTrxDeviceGlobalItr;
guint16  numTrxDeviceGlobal;
guint8   numAntsPerTrxLayerGlobalItr;
guint16  numAntsPerLayerGlobal;
guint16  numCarriersGlobal;
guint16  numCarriersGlobalItr;
guint8   numRxPathsGlobal;
guint8   numRxPathsGlobalItr;
guint8   numSlotsGlobal;
guint8   numSlotsGlobalItr;
guint8   numSymbolsGlobal;
guint8   numSymbolsGlobalItr;
guint8   remainingBytesToBoundary = 0;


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
    FT_UINT16, BASE_HEX, VALS(rfapi_msg_header_string), 0x0,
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
    { "numTxPathsPerCarrier", "rfapi_sdk.msg_numpathspercarrier.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &band,
    { "band", "rfapi_sdk.msg_band.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rfSwState,
    { "rfSwState", "rfapi_sdk.msg_rfSwState.len_body",
    FT_UINT16, BASE_HEX, VALS(rfapi_sw_state_string), 0x0,
    NULL, HFILL } },
    { &subband,
    { "subband", "rfapi_sdk.msg_subband.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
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
    { "txPathId", "rfapi_sdk.msg_pathid.len_body",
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
    { &txCCGainAdj1,
    { "TXCCGain", "rfapi_sdk.msg_txCCGainAdj1.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numTrxDevicesh,
    { "numTrxDevices", "rfapi_sdk.msg_numTrxDevicesh.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numAntsPerTrxLayerh,
    { "numAntsPerTrxLayer", "rfapi_sdk.msg_numAntsPerTrxLayerh.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numAntModules,
    { "numAntModules", "rfapi_sdk.msg_numAntModules.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numInstalledAntModules,
    { "numInstalledAntModules", "rfapi_sdk.msg_numInstalledAntModules.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &antModId,
    { "antModId", "rfapi_sdk.msg_antModId.len_body",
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
    { &flags,
    { "flags", "rfapi_sdk.msg_flags.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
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
    { &maxIbw,
    { "maxIbw", "rfapi_sdk.msg_maxIbw.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxObw,
    { "maxObw", "rfapi_sdk.msg_maxObw.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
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
    { &txPowerAdj,
    { "txPowerAdjust", "rfapi_sdk.msg_txPowerAdjust.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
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
    FT_UINT16, BASE_DEC, NULL, 0x0,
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
    { "maxNumBeamsInTrxDevicePerLayer", "rfapi_sdk.msg_maxBeamsInTrxDeviceLayer.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxBeamsInTablePerLayer,
    { "maxNumBeamsPerLayer", "rfapi_sdk.msg_maxBeamsInTablePerLayer.len_body",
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
    { &getCapMinTxAntGain,
    { "minTxAntGain", "rfapi_sdk.msg_getCapMinTxAntGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxTxAntGain,
    { "maxTxAntGain", "rfapi_sdk.msg_getCapMaxTxAntGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMinRxAntGain,
    { "minRxAntGain", "rfapi_sdk.msg_getCapMinRxAntGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxRxAntGain,
    { "maxRxAntGain", "rfapi_sdk.msg_getCapMaxRxAntGain.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMinPerfTemp,
    { "minPerformaceTemperature", "rfapi_sdk.msg_getCapMinPerfTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxPerfTemp,
    { "maxPerformanceTemperature", "rfapi_sdk.msg_getCapMaxPerfTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMinOperatingTemp,
    { "minOperatingTemperature", "rfapi_sdk.msg_getCapMinOperatingTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxOperatingTemp,
    { "maxOperatingTemperature", "rfapi_sdk.msg_getCapMaxOperatingTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapAntHardwareId,
    { "AntHardwareId", "rfapi_sdk.msg_getCapAntHardwareId.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getnumTrxDevices,
    { "numTrxDevices", "rfapi_sdk.msg_numTrxDevices.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getnumAntsPerTrxLayer,
    { "numAntsPerTrxLayer", "rfapi_sdk.msg_numAntsPerTrxLayer.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapNumBands,
    { "numBands", "rfapi_sdk.msg_getCapNumBands.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getnumRfPaths,
    { "numRfPaths", "rfapi_sdk.msg_getnumRfPaths.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapBand,
    { "band", "rfapi_sdk.msg_getCapBand.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMinTxPower,
    { "minTxPower", "rfapi_sdk.msg_getCapMinTxPower.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxTxPower,
    { "maxTxPower", "rfapi_sdk.msg_getCapMaxTxPower.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapLimTxPower,
    { "limTxPower", "rfapi_sdk.msg_getCapLimTxPower.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMinFreq,
    { "minFreq", "rfapi_sdk.msg_getCapMinFreq.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxFreq,
    { "maxFreq", "rfapi_sdk.msg_getCapMaxFreq.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxIbw,
    { "maxIbw", "rfapi_sdk.msg_getCapMaxIbw.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &getCapMaxObw,
    { "maxObw", "rfapi_sdk.msg_getCapMaxObw.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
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
    { &attackCountThresholdRxagc,
    { "attackCountThreshold", "rfapi_sdk.attackCountThresholdRxagc.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &recoveryCountThresholdRxagc,
    { "recoveryCountThreshold", "rfapi_sdk.recoveryCountThresholdRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &recoveryDelayRxagc,
    { "recoveryDelay", "rfapi_sdk.recoveryDelayRxagc.len_body",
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
    { &numRxPathsWbrssi,
    { "numRxPaths", "rfapi_sdk.msg_numRxPathsWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numSlotsWbrssi,
    { "numSlots", "rfapi_sdk.msg_numSlotsWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &dataValidWbrssi,
    { "dataValid", "rfapi_sdk.msg_dataValidWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxPathIdWbrssi,
    { "rxPathId", "rfapi_sdk.msg_rxPathIdWbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symSfnWbrssi,
    { "sfn", "rfapi_sdk.msg_sfnWbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symSlotWbrssi,
    { "slot", "rfapi_sdk.msg_slotWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symIdxWbrssi,
    { "symbol", "rfapi_sdk.msg_symbolWbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &lnaGainStateWbrssi,
    { "lnaGainState", "rfapi_sdk.msg_lnaGainStateWbrssi.len_body",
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
    { &txPowerReqIdx,
    { "txPowerReqIdx", "rfapi_sdk.msg_txPowerReqIdx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sfnTxPower,
    { "sfn", "rfapi_sdk.msg_sfnTxPower.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slotTxPower,
    { "slot", "rfapi_sdk.msg_slotTxPower.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &scsTxPower,
    { "scs", "rfapi_sdk.msg_scsTxPower.len_body",
    FT_UINT8, BASE_HEX, VALS(rfapi_scs_freq_string_rssi), 0x0,
    NULL, HFILL } },
    { &numTxPathsTxPower,
    { "numTxPaths", "rfapi_sdk.msg_numTxPathsTxPower.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numTrxDevicesTxPower,
    { "numTrxDevices", "rfapi_sdk.msg_numTrxDevicesTxPower.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPathIdTxPower,
    { "txPathId", "rfapi_sdk.msg_txPathIdTxPower.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPowerDbmTxPower,
    { "txPowerDbm", "rfapi_sdk.msg_txPowerDbmTxPower.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trxDeviceNumTxPower,
    { "trxDeviceNum", "rfapi_sdk.msg_trxDeviceNumTxPower.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &tssiReqIdx,
    { "tssiReqIdx", "rfapi_sdk.msg_tssiReqIdxTssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sfnTssi,
    { "sfn", "rfapi_sdk.msg_sfnTssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slotTssi,
    { "slot", "rfapi_sdk.msg_slotTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &scsTssi,
    { "scs", "rfapi_sdk.msg_scsTssi.len_body",
    FT_UINT8, BASE_HEX, VALS(rfapi_scs_freq_string_rssi), 0x0,
    NULL, HFILL } },
    { &chainTypeTssi,
    { "chainType", "rfapi_sdk.msg_chainTypeTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &carrierIdTssi,
    { "carrierId", "rfapi_sdk.msg_carrierIdTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPathIdTssi,
    { "txPathId", "rfapi_sdk.msg_txPathIdTssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &startSymbolTssi,
    { "startSymbol", "rfapi_sdk.msg_startSymbolTssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numSymbolsTssi,
    { "numSymbols", "rfapi_sdk.msg_numSymbolsTssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &avgTssidBfs,
    { "avgTssidBfs", "rfapi_sdk.msg_avgTssidBfs.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &eirpdBmTssi,
    { "eirpdBm", "rfapi_sdk.msg_eirpdBmTssi.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trpdBmTssi,
    { "trpdBm", "rfapi_sdk.msg_trpdBmTssi.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numLayersAlarm,
    { "numLayers", "rfapi_sdk.msg_numLayersAlarm.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numTrxDevicesAlarm,
    { "numTrxDevices", "rfapi_sdk.msg_numTrxDevicesAlarm.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &moduleMaskAlarm,
    { "moduleAlarmMask", "rfapi_sdk.msg_moduleMaskAlarm.len_body",
    FT_UINT32, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    { &layerNumAlarm,
    { "layerNum", "rfapi_sdk.msg_layerNumAlarm.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &layerMaskAlarm,
    { "layerAlarmMask", "rfapi_sdk.msg_layerMaskAlarm.len_body",
    FT_UINT32, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    { &EIRPDbmAlarm,
    { "EIRPDbm", "rfapi_sdk.msg_EIRPDbmAlarm.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxGaindBAlarm,
    { "rxGaindb", "rfapi_sdk.msg_rxGaindBAlarm.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trxDeviceNumAlarm,
    { "trxDeviceNum", "rfapi_sdk.msg_trxDeviceNumAlarm.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &deviceMaskAlarm,
    { "deviceAlarmMask", "rfapi_sdk.msg_deviceMaskAlarm.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &tempAlarm,
    { "temperature", "rfapi_sdk.msg_tempAlarm.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &thresMaxTxOperatingPower,
    { "maxTxOperatingPower", "rfapi_sdk.msg_thresMaxTxOperatingPower.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &thresTxPowerLimit,
    { "txPowerLimit", "rfapi_sdk.msg_thresTxPowerLimit.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &thresMaxPerformanceTemp,
    { "maxPerformanceTemp", "rfapi_sdk.msg_thresMaxPerformanceTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &thresMinPerformanceTemp,
    { "minPerformanceTemp", "rfapi_sdk.msg_thresMinPerformanceTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &thresMaxOperatingTemp,
    { "maxOperatingTemp", "rfapi_sdk.msg_thresMaxOperatingTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &thresMinOperatingTemp,
    { "minOperatingTemp", "rfapi_sdk.msg_thresMinOperatingTemp.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &testIdx,
    { "testIdx", "rfapi_sdk.msg_testIdx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &testType,
    { "testType", "rfapi_sdk.msg_testType.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &testStatus,
    { "testStatus", "rfapi_sdk.msg_testStatus.len_body",
    FT_UINT32, BASE_HEX, NULL, 0x0,
    NULL, HFILL } },
    { &nbrssiReqIdxNbrssi,
    { "nbrssiReqIdx", "rfapi_sdk.msg_nbrssiReqIdxNbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sfnNbrssi,
    { "sfn", "rfapi_sdk.msg_sfnNbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slotNbrssi,
    { "slot", "rfapi_sdk.msg_slotNbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &scsNbrssi,
    { "scs", "rfapi_sdk.msg_scsNbrssi.len_body",
    FT_UINT8, BASE_HEX, VALS(rfapi_scs_freq_string_rssi), 0x0,
    NULL, HFILL } },
    { &numSlotsNbrssi,
    { "numSlots", "rfapi_sdk.msg_numSlotsNbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numRxPathsNbrssi,
    { "numRxPaths", "rfapi_sdk.msg_numRxPathsNbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numCarriersNbrssi,
    { "numCarriers", "rfapi_sdk.msg_numCarriersNbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &carrierIdNbrssi,
    { "carrierId", "rfapi_sdk.msg_carrierIdNbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &dataValidNbrssi,
    { "dataValid", "rfapi_sdk.msg_dataValidNbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxPathIdNbrssi,
    { "rxPathId", "rfapi_sdk.msg_rxPathIdNbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symbSfnNbrssi,
    { "sfn", "rfapi_sdk.msg_sfnNbrssi.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symbSlotNbrssi,
    { "slot", "rfapi_sdk.msg_slotNbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symbIdxNbrssi,
    { "symbolIdx", "rfapi_sdk.msg_symbIdxNbrssi.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &symbRssidBFSNbrssi,
    { "symbRSSIdBFS", "rfapi_sdk.msg_symbRssidBFSNbrssi.len_body",
    FT_INT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &reqIdx,
    { "reqIdx", "rfapi_sdk.msg_reqIdxreqIdx.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trxDeviceNumRegData,
    { "trxDeviceNum", "rfapi_sdk.trxDeviceNumRegData.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &regDataFetchTypeRegData,
    { "regDataFetchType", "rfapi_sdk.regDataFetchTypeRegData.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &beamIdRegData,
    { "beamId", "rfapi_sdk.beamIdRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numTrxDevicesRegData,
    { "numTrxDevices", "rfapi_sdk.numTrxDevicesRegData.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trxDevReadStatusRegData,
    { "trxDevReadStatus", "rfapi_sdk.trxDevReadStatusRegData.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxCodebookIndexRegData,
    { "rxCodebookIndex", "rfapi_sdk.rxCodebookIndexRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txCodebookIndexRegData,
    { "txCodebookIndex", "rfapi_sdk.txCodebookIndexRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxBeamIdsRegData,
    { "rxBeamIds", "rfapi_sdk.rxBeamIdsRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txBeamIdsRegData,
    { "txBeamIds", "rfapi_sdk.txBeamIdsRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxAntElementOnOffRegData,
    { "rxAntElementOnOff", "rfapi_sdk.rxAntElementOnOffRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txAntElementOnOffRegData,
    { "txAntElementOnOff", "rfapi_sdk.txAntElementOnOffRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numLayersRegData,
    { "numLayers", "rfapi_sdk.numLayersRegData.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numCodebookEntriesRegData,
    { "numCodebookEntries", "rfapi_sdk.numCodebookEntriesRegData.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &codebookIdxRegData,
    { "codebookIdx", "rfapi_sdk.codebookIdxRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPhaseShifterQ1Elem12RegData,
    { "txPhaseShifterQ1Elem12", "rfapi_sdk.txPhaseShifterQ1Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPhaseShifterQ1Elem34RegData,
    { "txPhaseShifterQ1Elem34", "rfapi_sdk.txPhaseShifterQ1Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPhaseShifterQ2Elem12RegData,
    { "txPhaseShifterQ2Elem12", "rfapi_sdk.txPhaseShiferQ2Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPhaseShifterQ2Elem34RegData,
    { "txPhaseShifterQ2Elem34", "rfapi_sdk.txPhaseShifterQ2Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txEnableQ1RegData,
    { "txEnableQ1", "rfapi_sdk.txEnableQ1RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txEnableQ2RegData,
    { "txEnableQ2", "rfapi_sdk.txEnableQ2RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txEnableLayer1RegData,
    { "txEnableLayer1", "rfapi_sdk.txEnableLayer1RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txEnableLoVcoRegData,
    { "txEnableLoVco", "rfapi_sdk.txEnableLoVcoRegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txFineGainQ1Elem12RegData,
    { "txFineGainQ1Elem12", "rfapi_sdk.txFineGainQ1Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txFineGainQ1Elem34RegData,
    { "txFineGainQ1Elem34", "rfapi_sdk.txFineGainQ1Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txFineGainQ2Elem12RegData,
    { "txFineGainQ2Elem12", "rfapi_sdk.txFineGainQ2Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txFineGainQ2Elem34RegData,
    { "txFineGainQ2Elem34", "rfapi_sdk.txFineGainQ2Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxPhaseShifterQ1Elem12RegData,
    { "rxPhaseShifterQ1Elem12", "rfapi_sdk.rxPhaseShifterQ1Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxPhaseShifterQ1Elem34RegData,
    { "rxPhaseShifterQ1Elem34", "rfapi_sdk.rxPhaseShifterQ1Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxPhaseShifterQ2Elem12RegData,
    { "rxPhaseShifterQ2Elem12", "rfapi_sdk.rxPhaseShifterQ2Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxPhaseShifterQ2Elem34RegData,
    { "rxPhaseShifterQ2Elem34", "rfapi_sdk.rxPhaseShifterQ2Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxFineGainQ1Elem12RegData,
    { "rxFineGainQ1Elem12", "rfapi_sdk.rxFineGainQ1Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxFineGainQ1Elem34RegData,
    { "rxFineGainQ1Elem34", "rfapi_sdk.rxFineGainQ1Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxFineGainQ2Elem12RegData,
    { "rxFineGainQ2Elem12", "rfapi_sdk.rxFineGainQ2Elem12RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxFineGainQ2Elem34RegData,
    { "rxFineGainQ2Elem34", "rfapi_sdk.rxFineGainQ2Elem34RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxEnableQ1RegData,
    { "rxEnableQ1", "rfapi_sdk.rxEnableQ1RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxEnableQ2RegData,
    { "rxEnableQ2", "rfapi_sdk.rxEnableQ2RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxEnableLayer1RegData,
    { "rxEnableLayer1", "rfapi_sdk.rxEnableLayer1RegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxEnableLOVCORegData,
    { "rxEnableLOVCO", "rfapi_sdk.rxEnableLOVCORegData.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &trxDeviceNumRegData,
    { "trxDeviceNum", "rfapi_sdk.trxDeviceNumRegData.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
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
  else if(id == SET_ITERATORS_GET_REG_DATA_RSP)
  {
    if(numCodebookEntriesItrRegData == numCodebookEntriesGetRegDataGlobal
       && numLayersItrRegData != numLayersGetRegDataGlobal)
    {
      numCodebookEntriesItrRegData = 1;
      numLayersItrRegData += 1;
    }
    else if(numCodebookEntriesItrRegData == numCodebookEntriesGetRegDataGlobal
            && numLayersItrRegData == numLayersGetRegDataGlobal)
    {
      numCodebookEntriesItrRegData = 1;
      numLayersItrRegData = 1;
      numTrxDevicesItrRegData += 1;
    }
  }
}

static void
dissect_rf_enable_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8 exec_now;
  guint8 slotTemp;
  guint8 scsTemp;
  guint16 frameTemp;
  guint32  exectime1;
  proto_item* ti1;
  proto_item* ti;
  guint16 systemframeTemp;
  guint8 subframeTemp;
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  guint16 ti_len;

  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc19 = NULL;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen, sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc19 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc19, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc19, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    exec_now = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc19, execnow, tvb, *plen, sizeof(exec_now), exec_now);
    *plen += sizeof(exec_now);

    exectime1 = sci_tvb_get_ntohl(tvb, *plen);
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc19, proto_rfapi_sdk, tvb,
                                         *plen, sizeof(exectime1),"execTime: %d",exectime1);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

    frameTemp = sci_tvb_get_ntohs(tvb, *plen);
    systemframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, systemframe, tvb, *plen,
                        sizeof(systemframeTemp), systemframeTemp);

    subframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, subframe, tvb, *plen, sizeof(subframeTemp),
                        subframeTemp);
    *plen += sizeof(frameTemp);

    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, slot1, tvb, *plen, sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);

    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, scs, tvb, *plen, sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);

    proto_item_set_len(ti, (*plen-ti_len));
  }
}

static void
dissect_rf_rxagc_ctrl_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16    pathIdTemp ;
  guint8     enableTemp ;
  guint8     numRxPathsTemp ;
  guint8     forceGainTemp ;
  guint8     gainIdxTemp ;
  guint16    attackCountThresholdTemp ;
  guint8     recoveryCountThresholdTemp ;
  guint16    recoveryDelayTemp ;
  guint8     numRxPathsItr ;
  guint16    wbrssiPeakWindowTemp ;
  gint16     wbrssiTargetTemp ;
  guint16    wbrssiThresholdTemp ;
  guint8     gainStepTemp ;
  gint16     temp  = 0;
  guint8     sizePerIterartion = 0;
  guint32    flagsTemp;
  guint8     numAntModulesTemp;
  guint8     numAntModulesItr;
  guint8     antModIdTemp;
  guint16    reqIdxTemp;
  guint16    ti_len;

  proto_item* ti1;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc19 = NULL;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc_expand = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen, sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                         tvb, *plen, 0,"AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc19 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc19, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc19, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    numRxPathsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc19, numRxPathsRxagc, tvb, *plen,
                        sizeof(numRxPathsTemp),numRxPathsTemp);
    *plen += sizeof(numRxPathsTemp);

    sizePerIterartion = sizeof(pathIdTemp) + sizeof(enableTemp)+ sizeof(forceGainTemp) +
                        sizeof(gainIdxTemp) + sizeof(attackCountThresholdTemp) +
                        sizeof(recoveryCountThresholdTemp) +sizeof(recoveryDelayTemp) +
                        sizeof(wbrssiPeakWindowTemp) + sizeof(wbrssiThresholdTemp) +
                        sizeof(gainStepTemp) + sizeof(wbrssiTargetTemp);

    for(numRxPathsItr = 0; numRxPathsItr < numRxPathsTemp; numRxPathsItr++)
    {
      ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc19, proto_rfapi_sdk, tvb, *plen,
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

      attackCountThresholdTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, attackCountThresholdRxagc, tvb, *plen,
                          sizeof(attackCountThresholdTemp), attackCountThresholdTemp);
      *plen += sizeof(attackCountThresholdTemp);

      recoveryCountThresholdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, recoveryCountThresholdRxagc, tvb, *plen,
                          sizeof(recoveryCountThresholdTemp), recoveryCountThresholdTemp);
      *plen += sizeof(recoveryCountThresholdTemp);

      recoveryDelayTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc_expand, recoveryDelayRxagc, tvb, *plen,
                          sizeof(recoveryDelayTemp), recoveryDelayTemp);
      *plen += sizeof(recoveryDelayTemp);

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

    proto_item_set_len(ti1, (*plen - ti_len));
  }
}

static void
dissect_rf_get_wbrssi_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8  numAntModulesTemp;
  guint8  antModIdTemp;
  guint8  numAntModulesItr;
  guint16 wbrssiReqIdxTemp;
  guint8  scsTemp;
  guint16 sfnTemp;
  guint8  slotTemp;
  guint8  numSlotsTemp;
  guint16 ti_len;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, sizeof(antModIdTemp),
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    wbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(wbrssiReqIdxTemp), wbrssiReqIdxTemp);
    *plen += sizeof(wbrssiReqIdxTemp);

    sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, sfnWbrssi, tvb, *plen,
                        sizeof(sfnTemp), sfnTemp);
    *plen += sizeof(sfnTemp);

    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, slotWbrssi, tvb, *plen,
                        sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);

    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, scsWbrssi, tvb, *plen,
                        sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);

    numSlotsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numSlotsWbrssi, tvb, *plen,
                        sizeof(numSlotsTemp), numSlotsTemp);
    *plen += sizeof(numSlotsTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_get_tssi_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32   flagsTemp;
  guint8    numAntModulesTemp;
  guint8    antModIdTemp;
  guint8    numAntModulesItr;
  guint16   tssiReqIdxTemp;
  guint16   sfnTemp;
  guint8    slotTemp;
  guint8    scsTemp;
  guint8    chainTypeTemp;
  guint16   txPathIdTemp;
  guint8    carrierIdTemp;
  guint8    startSymbolTemp;
  guint16   numSymbolsTemp;
  guint16   ti_len;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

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

    txPathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, txPathIdTssi, tvb, *plen,
                        sizeof(txPathIdTemp), txPathIdTemp);
    *plen += sizeof(txPathIdTemp);

    startSymbolTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, startSymbolTssi, tvb, *plen,
                        sizeof(startSymbolTemp), startSymbolTemp);
    *plen += sizeof(startSymbolTemp);

    numSymbolsTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numSymbolsTssi, tvb, *plen,
                        sizeof(numSymbolsTemp), numSymbolsTemp);
    *plen += sizeof(numSymbolsTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_get_tx_power_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  flagsTemp;
  guint8   numAntModulesTemp;
  guint8   antModIdTemp;
  guint16  reqIdxTemp;
  guint8   numAntModulesItr;
  guint8   scsTemp;
  guint16  sfnTemp;
  guint8   slotTemp;
  guint16  ti_len;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, sfnTxPower, tvb, *plen,
                        sizeof(sfnTemp), sfnTemp);
    *plen += sizeof(sfnTemp);

    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, slotTxPower, tvb, *plen,
                        sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);

    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, scsTxPower, tvb, *plen,
                        sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_get_reg_data_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8    trxDeviceNumTemp;
  guint8    regDataFetchTypeTemp;
  guint16   beamIdTemp;

  proto_tree* rfapi_sdk_msg_dsc = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, trxDeviceNumRegData, tvb, *plen,
                      sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
  *plen += sizeof(trxDeviceNumTemp);

  regDataFetchTypeTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, regDataFetchTypeRegData, tvb, *plen,
                      sizeof(regDataFetchTypeTemp), regDataFetchTypeTemp);
  *plen += sizeof(regDataFetchTypeTemp);

  beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, beamIdRegData, tvb, *plen,
                      sizeof(beamIdTemp), beamIdTemp);
  *plen += sizeof(beamIdTemp);
}

static void
dissect_rf_get_reg_data_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32      statusTemp;
  guint8       trxDeviceNumTemp;
  guint8       trxDevReadStatusTemp;
  guint16      rxCodebookIndexTemp;
  guint16      txCodebookIndexTemp;
  guint16      rxBeamIdsTemp;
  guint16      txBeamIdsTemp;
  guint16      rxAntElementOnOffTemp;
  guint16      txAntElementOnOffTemp;
  guint16      codebookIdxTemp;
  guint16      beamIdTemp;
  guint16      txPhaseShifterQ1Elem12Temp;
  guint16      txPhaseShifterQ1Elem34Temp;
  guint16      txPhaseShifterQ2Elem12Temp;
  guint16      txPhaseShifterQ2Elem34Temp;
  guint16      txEnableQ1Temp;
  guint16      txEnableQ2Temp;
  guint16      txEnableLayer1Temp;
  guint16      txEnableLoVcoTemp;
  guint16      txFineGainQ1Elem12Temp;
  guint16      txFineGainQ1Elem34Temp;
  guint16      txFineGainQ2Elem12Temp;
  guint16      txFineGainQ2Elem34Temp;
  guint16      rxPhaseShifterQ1Elem12Temp;
  guint16      rxPhaseShifterQ1Elem34Temp;
  guint16      rxPhaseShifterQ2Elem12Temp;
  guint16      rxPhaseShifterQ2Elem34Temp;
  guint16      rxFineGainQ1Elem12Temp;
  guint16      rxFineGainQ1Elem34Temp;
  guint16      rxFineGainQ2Elem12Temp;
  guint16      rxFineGainQ2Elem34Temp;
  guint16      rxEnableQ1Temp;
  guint16      rxEnableQ2Temp;
  guint16      rxEnableLayer1Temp;
  guint16      rxEnableLOVCOTemp;
  guint8       numTrxDevicesItr;
  guint8       numLayersItr;
  guint8       second_half_packet;
  guint8       numCodebookEntriesItr;
  gint16 packs = vend_spec_len;
  proto_tree*  rfapi_sdk_msg_dsc = NULL;
  proto_tree*  rfapi_sdk_msg_dsc1 = NULL;
  proto_tree*  rfapi_sdk_msg_dsc2 = NULL;
  proto_tree*  rfapi_sdk_msg_dsc3 = NULL;
  proto_tree*  rfapi_sdk_msg_dsc4 = NULL;
  proto_item*  ti1;
  proto_item*  ti2;
  proto_item*  ti3;
  proto_item*  ti4;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    regDataFetchTypeGlobal = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, regDataFetchTypeRegData, tvb, *plen,
                        sizeof(regDataFetchTypeGlobal), regDataFetchTypeGlobal);
    *plen += sizeof(regDataFetchTypeGlobal);

    numTrxDevicesGetRegDataGlobal = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numTrxDevicesRegData, tvb, *plen,
                        sizeof(numTrxDevicesGetRegDataGlobal), numTrxDevicesGetRegDataGlobal);
    *plen += sizeof(numTrxDevicesGetRegDataGlobal);

    numTrxDevicesItrRegData = 1;
    numLayersItrRegData = 1;
    numCodebookEntriesItrRegData = 1;

    locationBrokenGetRegData = NO_PARAM;
    lastParamSuccessGetRegData = NO_PARAM;
    ifHalfBrokenGetRegData = NO_PARAM;

  }
  else
  {
    packs += sizeof(statusTemp) + sizeof(regDataFetchTypeGlobal)
           + sizeof(numTrxDevicesGetRegDataGlobal);
  }
  packs = packs - SIZE_OF_COMMON_MSG_HEADER - ( sizeof(statusTemp) +
          sizeof(regDataFetchTypeGlobal) + sizeof(numTrxDevicesGetRegDataGlobal));

  for (numTrxDevicesItr = numTrxDevicesItrRegData; numTrxDevicesItr <=
       numTrxDevicesGetRegDataGlobal; numTrxDevicesItr++)
  {
    numTrxDevicesItrRegData = numTrxDevicesItr;
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
                                          0,"TrxDevice[%d]", numTrxDevicesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

    if(packs - sizeof(trxDeviceNumTemp) < 0 && packs != 0)
    {
      locationBrokenGetRegData = FIRST_PARAM;
      ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
      firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
      return ;
    }
    if(packs >= sizeof(trxDeviceNumTemp) && (locationBrokenGetRegData == FIRST_PARAM
       || locationBrokenGetRegData == NO_PARAM))
    {
      packs -= sizeof(trxDeviceNumTemp);
      trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, trxDeviceNumRegData, tvb, *plen,
                          sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
      lastParamSuccessGetRegData = FIRST_PARAM;
      locationBrokenGetRegData = NO_PARAM;
      *plen += sizeof(trxDeviceNumTemp);
    }
    if(packs - sizeof(trxDevReadStatusTemp) < 0 && packs != 0)
    {
      locationBrokenGetRegData = SECOND_PARAM;
      ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
      firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
      return ;
    }
    if(packs >= sizeof(trxDevReadStatusTemp) && (locationBrokenGetRegData == SECOND_PARAM
       || locationBrokenGetRegData == NO_PARAM))
    {
      packs -= sizeof(trxDevReadStatusTemp);
      trxDevReadStatusTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, trxDevReadStatusRegData, tvb, *plen,
                          sizeof(trxDevReadStatusTemp), trxDevReadStatusTemp);
      lastParamSuccessGetRegData = SECOND_PARAM;
      locationBrokenGetRegData = NO_PARAM;
      *plen += sizeof(trxDevReadStatusTemp);
    }
    if(regDataFetchTypeGlobal == 1 || regDataFetchTypeGlobal == 3)
    {
      if(packs < sizeof(rxCodebookIndexTemp) && packs != 0)
      {
        locationBrokenGetRegData = THIRD_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(rxCodebookIndexTemp) && (locationBrokenGetRegData == THIRD_PARAM ||
         locationBrokenGetRegData == NO_PARAM))
      {
        if(ifHalfBrokenGetRegData)
        {
          packs -= sizeof(rxCodebookIndexTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          rxCodebookIndexTemp = 0;
          rxCodebookIndexTemp = rxCodebookIndexTemp | second_half_packet;
          rxCodebookIndexTemp = (rxCodebookIndexTemp << SECOND_HALF_PACKET_BITS)
                              | (firstHalfPacketGetRegData);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxCodebookIndexRegData, tvb, *plen,
                             sizeof(rxCodebookIndexTemp)/2, rxCodebookIndexTemp);
          *plen += sizeof(rxCodebookIndexTemp)/2;
          ifHalfBrokenGetRegData = NO_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
        else
        {
          packs -= sizeof(rxCodebookIndexTemp);
          rxCodebookIndexTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxCodebookIndexRegData, tvb, *plen,
                             sizeof(rxCodebookIndexTemp), rxCodebookIndexTemp);
          *plen += sizeof(rxCodebookIndexTemp);
          lastParamSuccessGetRegData = THIRD_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
      }

      if(packs < sizeof(txCodebookIndexTemp) && packs != 0)
      {
        locationBrokenGetRegData = FOURTH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(txCodebookIndexTemp) && (locationBrokenGetRegData == FOURTH_PARAM ||
         locationBrokenGetRegData == NO_PARAM))
      {
        if(ifHalfBrokenGetRegData)
        {
          packs -= sizeof(txCodebookIndexTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          txCodebookIndexTemp = 0;
          txCodebookIndexTemp = txCodebookIndexTemp | second_half_packet;
          txCodebookIndexTemp = (txCodebookIndexTemp << SECOND_HALF_PACKET_BITS)
                              | (firstHalfPacketGetRegData);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, txCodebookIndexRegData, tvb, *plen,
                             sizeof(txCodebookIndexTemp)/2, txCodebookIndexTemp);
          *plen += sizeof(txCodebookIndexTemp)/2;
          ifHalfBrokenGetRegData = NO_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
        else
        {
          packs -= sizeof(txCodebookIndexTemp);
          txCodebookIndexTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, txCodebookIndexRegData, tvb, *plen,
                             sizeof(txCodebookIndexTemp), txCodebookIndexTemp);
          *plen += sizeof(txCodebookIndexTemp);
          lastParamSuccessGetRegData = FOURTH_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
      }
      if(packs < sizeof(rxBeamIdsTemp) && packs != 0)
      {
        locationBrokenGetRegData = FIFTH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(rxBeamIdsTemp) && (locationBrokenGetRegData == FIFTH_PARAM ||
         locationBrokenGetRegData == NO_PARAM))
      {
        if(ifHalfBrokenGetRegData)
        {
          packs -= sizeof(rxBeamIdsTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          rxBeamIdsTemp = 0;
          rxBeamIdsTemp = rxBeamIdsTemp | second_half_packet;
          rxBeamIdsTemp = (rxBeamIdsTemp << SECOND_HALF_PACKET_BITS)
                              | (firstHalfPacketGetRegData);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxBeamIdsRegData, tvb, *plen,
                             sizeof(rxBeamIdsTemp)/2, rxBeamIdsTemp);
          *plen += sizeof(rxBeamIdsTemp)/2;
          ifHalfBrokenGetRegData = NO_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
        else
        {
          packs -= sizeof(rxBeamIdsTemp);
          rxBeamIdsTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxBeamIdsRegData, tvb, *plen,
                             sizeof(rxBeamIdsTemp), rxBeamIdsTemp);
          *plen += sizeof(rxBeamIdsTemp);
          lastParamSuccessGetRegData = FIFTH_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
      }
      if(packs < sizeof(txBeamIdsTemp) && packs != 0)
      {
        locationBrokenGetRegData = SIXTH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(txBeamIdsTemp) && (locationBrokenGetRegData == SIXTH_PARAM ||
         locationBrokenGetRegData == NO_PARAM))
      {
        if(ifHalfBrokenGetRegData)
        {
          packs -= sizeof(txBeamIdsTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          txBeamIdsTemp = 0;
          txBeamIdsTemp = txBeamIdsTemp | second_half_packet;
          txBeamIdsTemp = (txBeamIdsTemp << SECOND_HALF_PACKET_BITS)
                              | (firstHalfPacketGetRegData);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, txBeamIdsRegData, tvb, *plen,
                             sizeof(txBeamIdsTemp)/2, txBeamIdsTemp);
          *plen += sizeof(txBeamIdsTemp)/2;
          ifHalfBrokenGetRegData = NO_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
        else
        {
          packs -= sizeof(txBeamIdsTemp);
          txBeamIdsTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, txBeamIdsRegData, tvb, *plen,
                             sizeof(txBeamIdsTemp), txBeamIdsTemp);
          *plen += sizeof(txBeamIdsTemp);
          lastParamSuccessGetRegData = SIXTH_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
      }
      if(packs < sizeof(rxAntElementOnOffTemp) && packs != 0)
      {
        locationBrokenGetRegData = SEVENTH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(rxAntElementOnOffTemp) && (locationBrokenGetRegData == SEVENTH_PARAM ||
         locationBrokenGetRegData == NO_PARAM))
      {
        if(ifHalfBrokenGetRegData)
        {
          packs -= sizeof(rxAntElementOnOffTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          rxAntElementOnOffTemp = 0;
          rxAntElementOnOffTemp = rxAntElementOnOffTemp | second_half_packet;
          rxAntElementOnOffTemp = (rxAntElementOnOffTemp << SECOND_HALF_PACKET_BITS)
                              | (firstHalfPacketGetRegData);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxAntElementOnOffRegData, tvb, *plen,
                             sizeof(rxAntElementOnOffTemp)/2, rxAntElementOnOffTemp);
          *plen += sizeof(rxAntElementOnOffTemp)/2;
          ifHalfBrokenGetRegData = NO_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
        else
        {
          packs -= sizeof(rxAntElementOnOffTemp);
          rxAntElementOnOffTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxAntElementOnOffRegData, tvb, *plen,
                             sizeof(rxAntElementOnOffTemp), rxAntElementOnOffTemp);
          *plen += sizeof(rxAntElementOnOffTemp);
          lastParamSuccessGetRegData = SEVENTH_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
      }
      if(packs < sizeof(txAntElementOnOffTemp) && packs != 0)
      {
        locationBrokenGetRegData = EIGHTH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(txAntElementOnOffTemp) && (locationBrokenGetRegData == EIGHTH_PARAM ||
         locationBrokenGetRegData == NO_PARAM))
      {
        if(ifHalfBrokenGetRegData)
        {
          packs -= sizeof(txAntElementOnOffTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          txAntElementOnOffTemp = 0;
          txAntElementOnOffTemp = txAntElementOnOffTemp | second_half_packet;
          txAntElementOnOffTemp = (txAntElementOnOffTemp << SECOND_HALF_PACKET_BITS)
                              | (firstHalfPacketGetRegData);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, txAntElementOnOffRegData, tvb, *plen,
                             sizeof(txAntElementOnOffTemp)/2, txAntElementOnOffTemp);
          *plen += sizeof(txAntElementOnOffTemp)/2;
          ifHalfBrokenGetRegData = NO_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
        else
        {
          packs -= sizeof(txAntElementOnOffTemp);
          txAntElementOnOffTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, txAntElementOnOffRegData, tvb, *plen,
                             sizeof(txAntElementOnOffTemp), txAntElementOnOffTemp);
          *plen += sizeof(txAntElementOnOffTemp);
          lastParamSuccessGetRegData = EIGHTH_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
      }
    }
    if(regDataFetchTypeGlobal == 2 || regDataFetchTypeGlobal == 3)
    {
     if(packs < sizeof(beamIdTemp) && packs != 0)
      {
        locationBrokenGetRegData = NINETH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(beamIdTemp) && (locationBrokenGetRegData == NINETH_PARAM ||
         locationBrokenGetRegData == NO_PARAM))
      {
        if(ifHalfBrokenGetRegData)
        {
          packs -= sizeof(beamIdTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          beamIdTemp = 0;
          beamIdTemp = beamIdTemp | second_half_packet;
          beamIdTemp = (beamIdTemp << SECOND_HALF_PACKET_BITS)
                              | (firstHalfPacketGetRegData);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, beamIdRegData, tvb, *plen,
                             sizeof(beamIdTemp)/2, beamIdTemp);
          *plen += sizeof(beamIdTemp)/2;
          ifHalfBrokenGetRegData = NO_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
        else
        {
          packs -= sizeof(beamIdTemp);
          beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, beamIdRegData, tvb, *plen,
                             sizeof(beamIdTemp), beamIdTemp);
          *plen += sizeof(beamIdTemp);
          lastParamSuccessGetRegData = NINETH_PARAM;
          locationBrokenGetRegData = NO_PARAM;
        }
      }
      if(packs - sizeof(numLayersGetRegDataGlobal) < 0 && packs != 0)
      {
        locationBrokenGetRegData = TENTH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(numLayersGetRegDataGlobal) && (locationBrokenGetRegData == TENTH_PARAM
         || locationBrokenGetRegData == NO_PARAM))
      {
        packs -= sizeof(numLayersGetRegDataGlobal);
        numLayersGetRegDataGlobal = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, numLayersRegData, tvb, *plen,
                            sizeof(numLayersGetRegDataGlobal), numLayersGetRegDataGlobal);
        lastParamSuccessGetRegData = TENTH_PARAM;
        locationBrokenGetRegData = NO_PARAM;
        *plen += sizeof(numLayersGetRegDataGlobal);
      }
      if(packs - sizeof(numCodebookEntriesGetRegDataGlobal) < 0 && packs != 0)
      {
        locationBrokenGetRegData = ELEVENTH_PARAM;
        ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
        firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(numCodebookEntriesGetRegDataGlobal) && (locationBrokenGetRegData
         == ELEVENTH_PARAM || locationBrokenGetRegData == NO_PARAM))
      {
        packs -= sizeof(numCodebookEntriesGetRegDataGlobal);
        numCodebookEntriesGetRegDataGlobal = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, numCodebookEntriesRegData, tvb, *plen,
                            sizeof(numCodebookEntriesGetRegDataGlobal),
                            numCodebookEntriesGetRegDataGlobal);
        lastParamSuccessGetRegData = ELEVENTH_PARAM;
        locationBrokenGetRegData = NO_PARAM;
        *plen += sizeof(numCodebookEntriesGetRegDataGlobal);
      }
      for (numLayersItr = numLayersItrRegData; numLayersItr <=
           numLayersGetRegDataGlobal; numLayersItr++)
      {
        for (numCodebookEntriesItr = numCodebookEntriesItrRegData; numCodebookEntriesItr
             <= numCodebookEntriesGetRegDataGlobal; numCodebookEntriesItr++)
        {
          numLayersItrRegData = numLayersItr;
          numCodebookEntriesItrRegData = numCodebookEntriesItr;
          ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb, *plen,
                                               0,"Layer[%d]CodebookEntry[%d]",
                                               numLayersItr,numCodebookEntriesItr);
          rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree1);
          if(packs < sizeof(codebookIdxTemp) && packs != 0)
          {
            locationBrokenGetRegData = TWELFTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(codebookIdxTemp) && (locationBrokenGetRegData == TWELFTH_PARAM ||
             locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(codebookIdxTemp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              codebookIdxTemp = 0;
              codebookIdxTemp = codebookIdxTemp | second_half_packet;
              codebookIdxTemp = (codebookIdxTemp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, codebookIdxRegData, tvb, *plen,
                                 sizeof(codebookIdxTemp)/2, codebookIdxTemp);
              *plen += sizeof(codebookIdxTemp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(codebookIdxTemp);
              codebookIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, codebookIdxRegData, tvb, *plen,
                                 sizeof(codebookIdxTemp), codebookIdxTemp);
              *plen += sizeof(codebookIdxTemp);
              lastParamSuccessGetRegData = TWELFTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(beamIdTemp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTEENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(beamIdTemp) && (locationBrokenGetRegData == THIRTEENTH_PARAM ||
             locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(beamIdTemp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              beamIdTemp = 0;
              beamIdTemp = beamIdTemp | second_half_packet;
              beamIdTemp = (beamIdTemp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamIdRegData, tvb, *plen,
                                 sizeof(beamIdTemp)/2, beamIdTemp);
              *plen += sizeof(beamIdTemp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(beamIdTemp);
              beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamIdRegData, tvb, *plen,
                                 sizeof(beamIdTemp), beamIdTemp);
              *plen += sizeof(beamIdTemp);
              lastParamSuccessGetRegData = THIRTEENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          ti3 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc2, proto_rfapi_sdk, tvb, *plen,
                                               0,"TX");
          rfapi_sdk_msg_dsc3 = proto_item_add_subtree(ti3, ett_rfapi_sdk_msg_data_subtree1);
          if(packs < sizeof(txPhaseShifterQ1Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = FOURTEENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txPhaseShifterQ1Elem12Temp) && (locationBrokenGetRegData
             == FOURTEENTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txPhaseShifterQ1Elem12Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txPhaseShifterQ1Elem12Temp = 0;
              txPhaseShifterQ1Elem12Temp = txPhaseShifterQ1Elem12Temp | second_half_packet;
              txPhaseShifterQ1Elem12Temp = (txPhaseShifterQ1Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ1Elem12RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ1Elem12Temp)/2, txPhaseShifterQ1Elem12Temp);
              *plen += sizeof(txPhaseShifterQ1Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txPhaseShifterQ1Elem12Temp);
              txPhaseShifterQ1Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ1Elem12RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ1Elem12Temp), txPhaseShifterQ1Elem12Temp);
              *plen += sizeof(txPhaseShifterQ1Elem12Temp);
              lastParamSuccessGetRegData = FOURTEENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txPhaseShifterQ1Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = FIFTEENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txPhaseShifterQ1Elem34Temp) && (locationBrokenGetRegData
             == FIFTEENTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txPhaseShifterQ1Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txPhaseShifterQ1Elem34Temp = 0;
              txPhaseShifterQ1Elem34Temp = txPhaseShifterQ1Elem34Temp | second_half_packet;
              txPhaseShifterQ1Elem34Temp = (txPhaseShifterQ1Elem34Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ1Elem34RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ1Elem34Temp)/2, txPhaseShifterQ1Elem34Temp);
              *plen += sizeof(txPhaseShifterQ1Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txPhaseShifterQ1Elem34Temp);
              txPhaseShifterQ1Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ1Elem34RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ1Elem34Temp), txPhaseShifterQ1Elem34Temp);
              *plen += sizeof(txPhaseShifterQ1Elem34Temp);
              lastParamSuccessGetRegData = FIFTEENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txPhaseShifterQ2Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = SIXTEENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txPhaseShifterQ2Elem12Temp) && (locationBrokenGetRegData
             == SIXTEENTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txPhaseShifterQ1Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txPhaseShifterQ2Elem12Temp = 0;
              txPhaseShifterQ2Elem12Temp = txPhaseShifterQ2Elem12Temp | second_half_packet;
              txPhaseShifterQ2Elem12Temp = (txPhaseShifterQ2Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ2Elem12RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ2Elem12Temp)/2, txPhaseShifterQ2Elem12Temp);
              *plen += sizeof(txPhaseShifterQ2Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txPhaseShifterQ2Elem12Temp);
              txPhaseShifterQ2Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ2Elem12RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ2Elem12Temp), txPhaseShifterQ2Elem12Temp);
              *plen += sizeof(txPhaseShifterQ2Elem12Temp);
              lastParamSuccessGetRegData = SIXTEENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txPhaseShifterQ2Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = SEVENTEENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txPhaseShifterQ2Elem34Temp) && (locationBrokenGetRegData
              == SEVENTEENTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txPhaseShifterQ1Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txPhaseShifterQ2Elem34Temp = 0;
              txPhaseShifterQ2Elem34Temp = txPhaseShifterQ2Elem34Temp | second_half_packet;
              txPhaseShifterQ2Elem34Temp = (txPhaseShifterQ2Elem34Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ2Elem34RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ2Elem34Temp)/2, txPhaseShifterQ2Elem34Temp);
              *plen += sizeof(txPhaseShifterQ2Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txPhaseShifterQ2Elem34Temp);
              txPhaseShifterQ2Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhaseShifterQ2Elem34RegData, tvb, *plen,
                                 sizeof(txPhaseShifterQ2Elem34Temp), txPhaseShifterQ2Elem34Temp);
              *plen += sizeof(txPhaseShifterQ2Elem34Temp);
              lastParamSuccessGetRegData = SEVENTEENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txEnableQ1Temp) && packs != 0)
          {
            locationBrokenGetRegData = EIGHTEENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txEnableQ1Temp) && (locationBrokenGetRegData == EIGHTEENTH_PARAM ||
             locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txEnableQ1Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txEnableQ1Temp = 0;
              txEnableQ1Temp = txEnableQ1Temp | second_half_packet;
              txEnableQ1Temp = (txEnableQ1Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableQ1RegData, tvb, *plen,
                                 sizeof(txEnableQ1Temp)/2, txEnableQ1Temp);
              *plen += sizeof(txEnableQ1Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txEnableQ1Temp);
              txEnableQ1Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableQ1RegData, tvb, *plen,
                                 sizeof(txEnableQ1Temp), txEnableQ1Temp);
              *plen += sizeof(txEnableQ1Temp);
              lastParamSuccessGetRegData = EIGHTEENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txEnableQ2Temp) && packs != 0)
          {
            locationBrokenGetRegData = NINETEENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txEnableQ2Temp) && (locationBrokenGetRegData == NINETEENTH_PARAM ||
             locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txEnableQ2Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txEnableQ2Temp = 0;
              txEnableQ2Temp = txEnableQ2Temp | second_half_packet;
              txEnableQ2Temp = (txEnableQ2Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableQ2RegData, tvb, *plen,
                                 sizeof(txEnableQ2Temp)/2, txEnableQ2Temp);
              *plen += sizeof(txEnableQ2Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txEnableQ2Temp);
              txEnableQ2Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableQ2RegData, tvb, *plen,
                                 sizeof(txEnableQ2Temp), txEnableQ2Temp);
              *plen += sizeof(txEnableQ2Temp);
              lastParamSuccessGetRegData = NINETEENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txEnableLayer1Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTIETH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txEnableLayer1Temp) && (locationBrokenGetRegData == TWENTIETH_PARAM ||
             locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txEnableLayer1Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txEnableLayer1Temp = 0;
              txEnableLayer1Temp = txEnableLayer1Temp | second_half_packet;
              txEnableLayer1Temp = (txEnableLayer1Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableLayer1RegData, tvb, *plen,
                                 sizeof(txEnableLayer1Temp)/2, txEnableLayer1Temp);
              *plen += sizeof(txEnableLayer1Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txEnableLayer1Temp);
              txEnableLayer1Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableLayer1RegData, tvb, *plen,
                                 sizeof(txEnableLayer1Temp), txEnableLayer1Temp);
              *plen += sizeof(txEnableLayer1Temp);
              lastParamSuccessGetRegData = TWENTIETH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txEnableLoVcoTemp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_FIRST_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txEnableLoVcoTemp) && (locationBrokenGetRegData
             == TWENTY_FIRST_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txEnableLoVcoTemp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txEnableLoVcoTemp = 0;
              txEnableLoVcoTemp = txEnableLoVcoTemp | second_half_packet;
              txEnableLoVcoTemp = (txEnableLoVcoTemp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableLoVcoRegData, tvb, *plen,
                                 sizeof(txEnableLoVcoTemp)/2, txEnableLoVcoTemp);
              *plen += sizeof(txEnableLoVcoTemp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txEnableLoVcoTemp);
              txEnableLoVcoTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txEnableLoVcoRegData, tvb, *plen,
                                 sizeof(txEnableLoVcoTemp), txEnableLoVcoTemp);
              *plen += sizeof(txEnableLoVcoTemp);
              lastParamSuccessGetRegData = TWENTY_FIRST_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txFineGainQ1Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_SECOND_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txFineGainQ1Elem12Temp) && (locationBrokenGetRegData
             == TWENTY_SECOND_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txFineGainQ1Elem12Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txFineGainQ1Elem12Temp = 0;
              txFineGainQ1Elem12Temp = txFineGainQ1Elem12Temp | second_half_packet;
              txFineGainQ1Elem12Temp = (txFineGainQ1Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ1Elem12RegData, tvb, *plen,
                                 sizeof(txFineGainQ1Elem12Temp)/2, txFineGainQ1Elem12Temp);
              *plen += sizeof(txFineGainQ1Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txFineGainQ1Elem12Temp);
              txFineGainQ1Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ1Elem12RegData, tvb, *plen,
                                 sizeof(txFineGainQ1Elem12Temp), txFineGainQ1Elem12Temp);
              *plen += sizeof(txFineGainQ1Elem12Temp);
              lastParamSuccessGetRegData = TWENTY_SECOND_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txFineGainQ1Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_THIRD_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txFineGainQ1Elem34Temp) && (locationBrokenGetRegData
             == TWENTY_THIRD_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txFineGainQ1Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txFineGainQ1Elem34Temp = 0;
              txFineGainQ1Elem34Temp = txFineGainQ1Elem34Temp | second_half_packet;
              txFineGainQ1Elem34Temp = (txFineGainQ1Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ1Elem34RegData, tvb, *plen,
                                 sizeof(txFineGainQ1Elem34Temp)/2, txFineGainQ1Elem34Temp);
              *plen += sizeof(txFineGainQ1Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txFineGainQ1Elem34Temp);
              txFineGainQ1Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ1Elem34RegData, tvb, *plen,
                                 sizeof(txFineGainQ1Elem34Temp), txFineGainQ1Elem34Temp);
              *plen += sizeof(txFineGainQ1Elem34Temp);
              lastParamSuccessGetRegData = TWENTY_THIRD_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txFineGainQ2Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_FOURTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txFineGainQ2Elem12Temp) && (locationBrokenGetRegData
             == TWENTY_FOURTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txFineGainQ2Elem12Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txFineGainQ2Elem12Temp = 0;
              txFineGainQ2Elem12Temp = txFineGainQ2Elem12Temp | second_half_packet;
              txFineGainQ2Elem12Temp = (txFineGainQ2Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ2Elem12RegData, tvb, *plen,
                                 sizeof(txFineGainQ2Elem12Temp)/2, txFineGainQ2Elem12Temp);
              *plen += sizeof(txFineGainQ2Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txFineGainQ2Elem12Temp);
              txFineGainQ2Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ2Elem12RegData, tvb, *plen,
                                 sizeof(txFineGainQ2Elem12Temp), txFineGainQ2Elem12Temp);
              *plen += sizeof(txFineGainQ2Elem12Temp);
              lastParamSuccessGetRegData = TWENTY_FOURTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(txFineGainQ2Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_FIFTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(txFineGainQ2Elem34Temp) && (locationBrokenGetRegData
             == TWENTY_FIFTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(txFineGainQ2Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              txFineGainQ2Elem34Temp = 0;
              txFineGainQ2Elem34Temp = txFineGainQ2Elem34Temp | second_half_packet;
              txFineGainQ2Elem34Temp = (txFineGainQ2Elem34Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ2Elem34RegData, tvb, *plen,
                                 sizeof(txFineGainQ2Elem34Temp)/2, txFineGainQ2Elem34Temp);
              *plen += sizeof(txFineGainQ2Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(txFineGainQ2Elem34Temp);
              txFineGainQ2Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc3, txFineGainQ2Elem34RegData, tvb, *plen,
                                 sizeof(txFineGainQ2Elem34Temp), txFineGainQ2Elem34Temp);
              *plen += sizeof(txFineGainQ2Elem34Temp);
              lastParamSuccessGetRegData = TWENTY_FIFTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if( packs == 0)
          {
            locationBrokenGetRegData = lastParamSuccessGetRegData + 1;
            ifHalfBrokenGetRegData = NO_PARAM;
            return;
          }
          ti4 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc2, proto_rfapi_sdk, tvb,
                                               *plen,0,"RX");
          rfapi_sdk_msg_dsc4 = proto_item_add_subtree(ti4, ett_rfapi_sdk_msg_data_subtree1);
          if(packs < sizeof(rxPhaseShifterQ1Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_SIXTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
          }
          if(packs >= sizeof(rxPhaseShifterQ1Elem12Temp) && (locationBrokenGetRegData
             == TWENTY_SIXTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxPhaseShifterQ1Elem12Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxPhaseShifterQ1Elem12Temp = 0;
              rxPhaseShifterQ1Elem12Temp = rxPhaseShifterQ1Elem12Temp | second_half_packet;
              rxPhaseShifterQ1Elem12Temp = (rxPhaseShifterQ1Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ1Elem12RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ1Elem12Temp)/2, rxPhaseShifterQ1Elem12Temp);
              *plen += sizeof(rxPhaseShifterQ1Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxPhaseShifterQ1Elem12Temp);
              rxPhaseShifterQ1Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ1Elem12RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ1Elem12Temp), rxPhaseShifterQ1Elem12Temp);
              *plen += sizeof(rxPhaseShifterQ1Elem12Temp);
              lastParamSuccessGetRegData = TWENTY_SIXTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxPhaseShifterQ1Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_SEVENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxPhaseShifterQ1Elem34Temp) && (locationBrokenGetRegData
             == TWENTY_SEVENTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxPhaseShifterQ1Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxPhaseShifterQ1Elem34Temp = 0;
              rxPhaseShifterQ1Elem34Temp = rxPhaseShifterQ1Elem34Temp | second_half_packet;
              rxPhaseShifterQ1Elem34Temp = (rxPhaseShifterQ1Elem34Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ1Elem34RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ1Elem34Temp)/2, rxPhaseShifterQ1Elem34Temp);
              *plen += sizeof(rxPhaseShifterQ1Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxPhaseShifterQ1Elem34Temp);
              rxPhaseShifterQ1Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ1Elem34RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ1Elem34Temp), rxPhaseShifterQ1Elem34Temp);
              *plen += sizeof(rxPhaseShifterQ1Elem34Temp);
              lastParamSuccessGetRegData = TWENTY_SEVENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxPhaseShifterQ2Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_EIGHTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxPhaseShifterQ2Elem12Temp) && (locationBrokenGetRegData
             == TWENTY_EIGHTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxPhaseShifterQ1Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxPhaseShifterQ2Elem12Temp = 0;
              rxPhaseShifterQ2Elem12Temp = rxPhaseShifterQ2Elem12Temp | second_half_packet;
              rxPhaseShifterQ2Elem12Temp = (rxPhaseShifterQ2Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ2Elem12RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ2Elem12Temp)/2, rxPhaseShifterQ2Elem12Temp);
              *plen += sizeof(rxPhaseShifterQ2Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxPhaseShifterQ2Elem12Temp);
              rxPhaseShifterQ2Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ2Elem12RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ2Elem12Temp), rxPhaseShifterQ2Elem12Temp);
              *plen += sizeof(rxPhaseShifterQ2Elem12Temp);
              lastParamSuccessGetRegData = TWENTY_EIGHTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxPhaseShifterQ2Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = TWENTY_NINTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxPhaseShifterQ2Elem34Temp) && (locationBrokenGetRegData
             == TWENTY_NINTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxPhaseShifterQ2Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxPhaseShifterQ2Elem34Temp = 0;
              rxPhaseShifterQ2Elem34Temp = rxPhaseShifterQ2Elem34Temp | second_half_packet;
              rxPhaseShifterQ2Elem34Temp = (rxPhaseShifterQ2Elem34Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ2Elem34RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ2Elem34Temp)/2, rxPhaseShifterQ2Elem34Temp);
              *plen += sizeof(rxPhaseShifterQ2Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxPhaseShifterQ2Elem34Temp);
              rxPhaseShifterQ2Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxPhaseShifterQ2Elem34RegData, tvb, *plen,
                                 sizeof(rxPhaseShifterQ2Elem34Temp), rxPhaseShifterQ2Elem34Temp);
              *plen += sizeof(rxPhaseShifterQ2Elem34Temp);
              lastParamSuccessGetRegData = TWENTY_NINTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxFineGainQ1Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTIETH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxFineGainQ1Elem12Temp) && (locationBrokenGetRegData
             == THIRTIETH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxFineGainQ1Elem12Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxFineGainQ1Elem12Temp = 0;
              rxFineGainQ1Elem12Temp = rxFineGainQ1Elem12Temp | second_half_packet;
              rxFineGainQ1Elem12Temp = (rxFineGainQ1Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ1Elem12RegData, tvb, *plen,
                                 sizeof(rxFineGainQ1Elem12Temp)/2, rxFineGainQ1Elem12Temp);
              *plen += sizeof(rxFineGainQ1Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxFineGainQ1Elem12Temp);
              rxFineGainQ1Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ1Elem12RegData, tvb, *plen,
                                 sizeof(rxFineGainQ1Elem12Temp), rxFineGainQ1Elem12Temp);
              *plen += sizeof(rxFineGainQ1Elem12Temp);
              lastParamSuccessGetRegData = THIRTIETH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxFineGainQ1Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTY_FIRST_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxFineGainQ1Elem34Temp) && (locationBrokenGetRegData
             == THIRTY_FIRST_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxFineGainQ1Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxFineGainQ1Elem34Temp = 0;
              rxFineGainQ1Elem34Temp = rxFineGainQ1Elem34Temp | second_half_packet;
              rxFineGainQ1Elem34Temp = (rxFineGainQ1Elem34Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ1Elem34RegData, tvb, *plen,
                                 sizeof(rxFineGainQ1Elem34Temp)/2, rxFineGainQ1Elem34Temp);
              *plen += sizeof(rxFineGainQ1Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxFineGainQ1Elem34Temp);
              rxFineGainQ1Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ1Elem34RegData, tvb, *plen,
                                 sizeof(rxFineGainQ1Elem34Temp), rxFineGainQ1Elem34Temp);
              *plen += sizeof(rxFineGainQ1Elem34Temp);
              lastParamSuccessGetRegData = THIRTY_FIRST_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxFineGainQ2Elem12Temp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTY_SECOND_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxFineGainQ2Elem12Temp) && (locationBrokenGetRegData
             == THIRTY_SECOND_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxFineGainQ2Elem12Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxFineGainQ2Elem12Temp = 0;
              rxFineGainQ2Elem12Temp = rxFineGainQ2Elem12Temp | second_half_packet;
              rxFineGainQ2Elem12Temp = (rxFineGainQ2Elem12Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ2Elem12RegData, tvb, *plen,
                                 sizeof(rxFineGainQ2Elem12Temp)/2, rxFineGainQ2Elem12Temp);
              *plen += sizeof(rxFineGainQ2Elem12Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxFineGainQ2Elem12Temp);
              rxFineGainQ2Elem12Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ2Elem12RegData, tvb, *plen,
                                 sizeof(rxFineGainQ2Elem12Temp), rxFineGainQ2Elem12Temp);
              *plen += sizeof(rxFineGainQ2Elem12Temp);
              lastParamSuccessGetRegData = THIRTY_SECOND_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxFineGainQ2Elem34Temp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTY_THIRD_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxFineGainQ2Elem34Temp) && (locationBrokenGetRegData
             == THIRTY_THIRD_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxFineGainQ2Elem34Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxFineGainQ2Elem34Temp = 0;
              rxFineGainQ2Elem34Temp = rxFineGainQ2Elem34Temp | second_half_packet;
              rxFineGainQ2Elem34Temp = (rxFineGainQ2Elem34Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ2Elem34RegData, tvb, *plen,
                                 sizeof(rxFineGainQ2Elem34Temp)/2, rxFineGainQ2Elem34Temp);
              *plen += sizeof(rxFineGainQ2Elem34Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxFineGainQ2Elem34Temp);
              rxFineGainQ2Elem34Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxFineGainQ2Elem34RegData, tvb, *plen,
                                 sizeof(rxFineGainQ2Elem34Temp), rxFineGainQ2Elem34Temp);
              *plen += sizeof(rxFineGainQ2Elem34Temp);
              lastParamSuccessGetRegData = THIRTY_THIRD_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxEnableQ1Temp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTY_FOURTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxEnableQ1Temp) && (locationBrokenGetRegData
             == THIRTY_FOURTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxEnableQ1Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxEnableQ1Temp = 0;
              rxEnableQ1Temp = rxEnableQ1Temp | second_half_packet;
              rxEnableQ1Temp = (rxEnableQ1Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableQ1RegData, tvb, *plen,
                                 sizeof(rxEnableQ1Temp)/2, rxEnableQ1Temp);
              *plen += sizeof(rxEnableQ1Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxEnableQ1Temp);
              rxEnableQ1Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableQ1RegData, tvb, *plen,
                                 sizeof(rxEnableQ1Temp), rxEnableQ1Temp);
              *plen += sizeof(rxEnableQ1Temp);
              lastParamSuccessGetRegData = THIRTY_FOURTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxEnableQ2Temp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTY_FIFTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxEnableQ2Temp) && (locationBrokenGetRegData
             == THIRTY_FIFTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxEnableQ2Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxEnableQ2Temp = 0;
              rxEnableQ2Temp = rxEnableQ2Temp | second_half_packet;
              rxEnableQ2Temp = (rxEnableQ2Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableQ2RegData, tvb, *plen,
                                 sizeof(rxEnableQ2Temp)/2, rxEnableQ2Temp);
              *plen += sizeof(rxEnableQ2Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxEnableQ2Temp);
              rxEnableQ2Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableQ2RegData, tvb, *plen,
                                 sizeof(rxEnableQ2Temp), rxEnableQ2Temp);
              *plen += sizeof(rxEnableQ2Temp);
              lastParamSuccessGetRegData = THIRTY_FIFTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxEnableLayer1Temp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTY_SIXTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxEnableLayer1Temp) && (locationBrokenGetRegData
             == THIRTY_SIXTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxEnableLayer1Temp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxEnableLayer1Temp = 0;
              rxEnableLayer1Temp = rxEnableLayer1Temp | second_half_packet;
              rxEnableLayer1Temp = (rxEnableLayer1Temp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableLayer1RegData, tvb, *plen,
                                 sizeof(rxEnableLayer1Temp)/2, rxEnableLayer1Temp);
              *plen += sizeof(rxEnableLayer1Temp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxEnableLayer1Temp);
              rxEnableLayer1Temp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableLayer1RegData, tvb, *plen,
                                 sizeof(rxEnableLayer1Temp), rxEnableLayer1Temp);
              *plen += sizeof(rxEnableLayer1Temp);
              lastParamSuccessGetRegData = THIRTY_SIXTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if(packs < sizeof(rxEnableLOVCOTemp) && packs != 0)
          {
            locationBrokenGetRegData = THIRTY_SEVENTH_PARAM;
            ifHalfBrokenGetRegData = PARAM_IS_BROKEN;
            firstHalfPacketGetRegData = tvb_get_guint8(tvb, *plen);
            return ;
          }
          if(packs >= sizeof(rxEnableLOVCOTemp) && (locationBrokenGetRegData
             == THIRTY_SEVENTH_PARAM || locationBrokenGetRegData == NO_PARAM))
          {
            if(ifHalfBrokenGetRegData)
            {
              packs -= sizeof(rxEnableLOVCOTemp)/2;
              second_half_packet = tvb_get_guint8(tvb, *plen);
              rxEnableLOVCOTemp = 0;
              rxEnableLOVCOTemp = rxEnableLOVCOTemp | second_half_packet;
              rxEnableLOVCOTemp = (rxEnableLOVCOTemp << SECOND_HALF_PACKET_BITS)
                                  | (firstHalfPacketGetRegData);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableLOVCORegData, tvb, *plen,
                                 sizeof(rxEnableLOVCOTemp)/2, rxEnableLOVCOTemp);
              *plen += sizeof(rxEnableLOVCOTemp)/2;
              ifHalfBrokenGetRegData = NO_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
            else
            {
              packs -= sizeof(rxEnableLOVCOTemp);
              rxEnableLOVCOTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc4, rxEnableLOVCORegData, tvb, *plen,
                                 sizeof(rxEnableLOVCOTemp), rxEnableLOVCOTemp);
              *plen += sizeof(rxEnableLOVCOTemp);
              lastParamSuccessGetRegData = THIRTY_SEVENTH_PARAM;
              locationBrokenGetRegData = NO_PARAM;
            }
          }
          if( packs == 0)
          {
            locationBrokenGetRegData = lastParamSuccessGetRegData + 1;
            if(locationBrokenGetRegData == THIRTY_EIGHTH_PARAM)
            {
              locationBrokenGetRegData = TWELFTH_PARAM;
            }
            ifHalfBrokenGetRegData = NO_PARAM;
            if(lastParamSuccessGetRegData == THIRTY_SEVENTH_PARAM)
            {
              if(numCodebookEntriesItrRegData != numCodebookEntriesGetRegDataGlobal
                 && numLayersItrRegData != numLayersGetRegDataGlobal &&
                 numTrxDevicesItrRegData != numTrxDevicesGetRegDataGlobal)
              {
                numCodebookEntriesItrRegData += 1;
              }
              else if(numCodebookEntriesItrRegData == numCodebookEntriesGetRegDataGlobal
                      && numLayersItrRegData != numLayersGetRegDataGlobal &&
                      numTrxDevicesItrRegData != numTrxDevicesGetRegDataGlobal)
              {
                numCodebookEntriesItrRegData = 1;
                numLayersItrRegData += 1;
              }
              else if(numCodebookEntriesItrRegData == numCodebookEntriesGetRegDataGlobal
                      && numLayersItrRegData == numLayersGetRegDataGlobal &&
                      numTrxDevicesItrRegData != numTrxDevicesGetRegDataGlobal)
              {
                numCodebookEntriesItrRegData = 1;
                numLayersItrRegData = 1;
                numTrxDevicesItrRegData += 1;
              }
            }
            return;
          }
          set_iterators(SET_ITERATORS_GET_REG_DATA_RSP);
        }
      }
    }
  }
}

static void
dissect_rf_get_tssi_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32      flagsTemp;
  guint8       numAntModulesTemp;
  guint8       antModIdTemp;
  guint8       numAntModulesItr;
  guint32      statusTemp;
  guint16      rfSwStateTemp;
  guint16      tssiReqIdxTemp;
  guint16      sfnTemp;
  guint8       slotTemp;
  guint8       scsTemp;
  guint8       chainTypeTemp;
  guint8       carrierIdTemp;
  guint16      txPathIdTemp;
  guint8       startSymbolTemp;
  guint16      numSymbolsTemp;
  gint16       avgTSSIdBfsTemp;
  gint16       eirpdBmTemp;
  gint16       trpdBmTemp;
  gint16       var;
  guint16      ti_len;
  proto_item*  ti;
  proto_tree*  rfapi_sdk_msg_dsc = NULL;
  proto_tree*  rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
          sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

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

    txPathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, txPathIdTssi, tvb, *plen,
                        sizeof(txPathIdTemp), txPathIdTemp);
    *plen += sizeof(txPathIdTemp);

    startSymbolTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, startSymbolTssi, tvb, *plen,
                        sizeof(startSymbolTemp), startSymbolTemp);
    *plen += sizeof(startSymbolTemp);

    numSymbolsTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numSymbolsTssi, tvb, *plen,
                        sizeof(numSymbolsTemp), numSymbolsTemp);
    *plen += sizeof(numSymbolsTemp);

    avgTSSIdBfsTemp = sci_tvb_get_ntohs(tvb, *plen);
    var = (short)avgTSSIdBfsTemp;
    proto_tree_add_int(rfapi_sdk_msg_dsc, avgTssidBfs, tvb, *plen,
                       sizeof(avgTSSIdBfsTemp), var);
    *plen += sizeof(avgTSSIdBfsTemp);

    eirpdBmTemp = sci_tvb_get_ntohs(tvb, *plen);
    var = (short)eirpdBmTemp;
    proto_tree_add_int(rfapi_sdk_msg_dsc, eirpdBmTssi, tvb, *plen,
                       sizeof(eirpdBmTemp), var);
    *plen += sizeof(eirpdBmTemp);

    trpdBmTemp = sci_tvb_get_ntohs(tvb, *plen);
    var = (short)trpdBmTemp;
    proto_tree_add_int(rfapi_sdk_msg_dsc, trpdBmTssi, tvb, *plen,
                       sizeof(trpdBmTemp), var);
    *plen += sizeof(trpdBmTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_disable_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  guint8 exec_now;
  guint8 slotTemp;
  guint8 scsTemp;
  guint16 frameTemp;
  guint16 systemframeTemp;
  guint8 subframeTemp;
  guint32  exectime1;
  guint16 ti_len;
  proto_item* ti;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
               sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    exec_now = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, execnow, tvb, *plen, sizeof(exec_now), exec_now);
    *plen += sizeof(exec_now);

    exectime1 = sci_tvb_get_ntohl(tvb, *plen);
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb, *plen,
                                         sizeof(exectime1),"execTime: %d",exectime1);
    rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree2);

    frameTemp = sci_tvb_get_ntohs(tvb, *plen);
    systemframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, systemframe, tvb, *plen,
                        sizeof(systemframeTemp), systemframeTemp);

    subframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, subframe, tvb, *plen,
                        sizeof(subframeTemp), subframeTemp);
    *plen += sizeof(frameTemp);

    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, slot1, tvb, *plen, sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);

    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, scs, tvb, *plen, sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_set_tx_power_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 pathIdTemp;
  gint16 txPowerDbmTemp;
  guint8 txPowerPathTemp;
  guint16 Num1_PDU_TLVs;
  gint16 var;
  guint8 sizePerIteration = 0;
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  guint16 ti_len;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,"AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    txPowerPathTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numTxPaths, tvb, *plen,
                        sizeof(txPowerPathTemp), txPowerPathTemp);
    *plen += sizeof(txPowerPathTemp);

    sizePerIteration = sizeof(pathIdTemp) + sizeof(txPowerDbmTemp);

    for (Num1_PDU_TLVs = 0; Num1_PDU_TLVs < txPowerPathTemp; Num1_PDU_TLVs++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb,
                                           *plen, sizePerIteration,"txPath[%d]",Num1_PDU_TLVs);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

      pathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
      if(Num1_PDU_TLVs == 0)
      {
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, pathId1, tvb, *plen, sizeof(pathIdTemp),
                            pathIdTemp);
        *plen += sizeof(pathIdTemp);
      }
      if(Num1_PDU_TLVs == 1)
      {
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, pathId2, tvb, *plen, sizeof(pathIdTemp),
                            pathIdTemp);
        *plen += sizeof(pathIdTemp);
      }
      txPowerDbmTemp = sci_tvb_get_ntohs(tvb, *plen);
      var = (short)txPowerDbmTemp;
      proto_tree_add_int(rfapi_sdk_msg_dsc2, txPowerDbm, tvb, *plen, sizeof(txPowerDbmTemp), var);
      *plen += sizeof(txPowerDbmTemp);
    }

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_config_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16  pathIdTemp;
  guint16  numCarriersTemp;
  guint16  numPathsPerCarrierTemp;
  guint16  bandTemp;
  guint32  bandwidth1Temp;
  guint32  frequency1Temp;
  gint16   txCCGainAdjTemp;
  gint16   a;
  guint16  carrierIdTemp;
  guint16  num_carr;
  guint16  num_path;
  guint32  flagsht;
  guint8   numAntModulesTemp;
  guint8   numAntModulesItr;
  guint8   antModIdTemp;
  guint16  reqIdxTemp;
  guint16  ti_len;
  guint16  ti1_len;
  guint16  ti2_len;
  proto_item* ti;
  proto_item* ti1;
  proto_item* ti2;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  proto_tree* rfapi_sdk_msg_dsc3 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsht = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsht), flagsht);
  *plen += sizeof(flagsht);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    bandTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, band, tvb, *plen,
                        sizeof(bandTemp), bandTemp);
    *plen += sizeof(bandTemp);

    numCarriersTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numCarriers, tvb, *plen,
                        sizeof(numCarriersTemp), numCarriersTemp);
    *plen += sizeof(numCarriersTemp);

    for (num_carr = 0; num_carr < numCarriersTemp; num_carr++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb, *plen,
                                           0,"Carrier[%d]", num_carr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
      ti1_len = *plen;

      carrierIdTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, carrierId, tvb, *plen,
                          sizeof(carrierIdTemp), carrierIdTemp);
      *plen += sizeof(carrierIdTemp);

      bandwidth1Temp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, bandwidth1, tvb, *plen,
                          sizeof(bandwidth1Temp),bandwidth1Temp);
      *plen += sizeof(bandwidth1Temp);

      frequency1Temp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, frequency1, tvb, *plen,
                          sizeof(frequency1Temp), frequency1Temp);
      *plen += sizeof(frequency1Temp);

      numPathsPerCarrierTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, numPathsPerCarrier, tvb, *plen,
                          sizeof(numPathsPerCarrierTemp), numPathsPerCarrierTemp);
      *plen += sizeof(numPathsPerCarrierTemp);

      for(num_path = 0; num_path < numPathsPerCarrierTemp; num_path++)
      {
        ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc2, proto_rfapi_sdk, tvb, *plen,
                                             0,"Path[%d]", num_path);
        rfapi_sdk_msg_dsc3 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree1);
        ti2_len = *plen;

        pathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc3, pathId, tvb, *plen,
                            sizeof(pathIdTemp), pathIdTemp);
        *plen += sizeof(pathIdTemp);

        txCCGainAdjTemp = sci_tvb_get_ntohs(tvb, *plen);
        a = (short)txCCGainAdjTemp;
        proto_tree_add_int(rfapi_sdk_msg_dsc3, txCCGainAdj1, tvb, *plen,
                           sizeof(txCCGainAdjTemp),a);
        *plen += sizeof(txCCGainAdjTemp);

        proto_item_set_len(ti2, (*plen - ti2_len));
      }

      proto_item_set_len(ti1, (*plen - ti1_len));
    }

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_hw_config_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16  bandTemp;
  guint16  numBandsTemp;
  guint16  numBandsItr;
  gint16   minTxPowerTemp;
  gint16   maxTxPowerTemp;
  guint32  minFreqTemp;
  guint32  maxFreqTemp;
  guint32  maxIbwTemp;
  guint32  maxObwTemp;
  guint8   antModIdTemp;
  guint8   numAntModulesTemp;
  guint32  flagsTemp;
  guint16  reqIdxTemp;
  guint8   numAntModulesItr;
  guint8   sizePerIteration = 0;
  gint16   a = 0;
  guint16  ti_len;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    numBandsTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numBands, tvb, *plen,
                        sizeof(numBandsTemp), numBandsTemp);
    *plen += sizeof(numBandsTemp);

    sizePerIteration = sizeof(bandTemp)  + sizeof(minTxPowerTemp) + sizeof(maxTxPowerTemp) +
                       sizeof(minFreqTemp) + sizeof(maxFreqTemp) + sizeof(maxIbwTemp) +
                       sizeof(maxObwTemp);

    for (numBandsItr = 0; numBandsItr < numBandsTemp; numBandsItr++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                           tvb, *plen, sizePerIteration,
                                           "Band[%d]", numBandsItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

      bandTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, band, tvb, *plen,
                           sizeof(bandTemp), bandTemp);
      *plen += sizeof(bandTemp);

      minTxPowerTemp =sci_tvb_get_ntohs(tvb, *plen);
      a = (short)minTxPowerTemp;
      proto_tree_add_int(rfapi_sdk_msg_dsc2, minTxPower, tvb, *plen,
                         sizeof(minTxPowerTemp), a);
      *plen += sizeof(minTxPowerTemp);

      maxTxPowerTemp = sci_tvb_get_ntohs(tvb, *plen);
      a = (short)maxTxPowerTemp;
      proto_tree_add_int(rfapi_sdk_msg_dsc2, maxTxPower, tvb, *plen,
                         sizeof(maxTxPowerTemp), a);
      *plen += sizeof(maxTxPowerTemp);

      minFreqTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, minFreq, tvb, *plen,
                          sizeof(minFreqTemp), minFreqTemp);
      *plen += sizeof(minFreqTemp);

      maxFreqTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, maxFreq, tvb, *plen,
                          sizeof(maxFreqTemp), maxFreqTemp);
      *plen += sizeof(maxFreqTemp);

      maxIbwTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, maxIbw, tvb, *plen,
                          sizeof(maxIbwTemp), maxIbwTemp);
      *plen += sizeof(maxIbwTemp);

      maxObwTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, maxObw, tvb, *plen,
                          sizeof(maxObwTemp), maxObwTemp);
      *plen += sizeof(maxObwTemp);
    }

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_get_capabilities_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint16 reqIdxTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, reqIdx, tvb, *plen,
                      sizeof(reqIdxTemp), reqIdxTemp);
  *plen += sizeof(reqIdxTemp);
}

static void
dissect_rf_get_capabilities_rsp
(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statusTemp;
  guint8  maxBeamSwitchesPerSlotTemp;
  guint8  maxComponentCarriersTemp;
  guint16 maxBeamsInTrxDeviceLayerTemp;
  guint16 maxBeamsInTablePerLayerTemp;
  guint16 minTxSlotLatencyTemp;
  guint16 minRxSlotLatencyTemp;
  gint16  minTxAntGainTemp;
  gint16  maxTxAntGainTemp;
  gint16  minRxAntGainTemp;
  gint16  maxRxAntGainTemp;
  gint16  minPerformanceTemperatureTemp;
  gint16  maxPerformanceTemperatureTemp;
  gint16  minOperatingTemperatureTemp;
  gint16  maxOperatingTemperatureTemp;
  guint16 antHardwareIdTemp;
  guint16 numBandsTemp;
  guint16 numBandsItr;

  proto_item* ti1;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  guint16  band_inloop;
  gint16   minTxPower_inloop;
  gint16   maxTxPower_inloop;
  gint16   limTxPower_inloop;
  guint32  minFreq_inloop;
  guint32  maxFreq_inloop;
  guint32  maxIbw_inloop;
  guint32  maxObw_inloop;
  guint32  flagsTemp;
  guint8   antModIdTemp;
  guint16  reqIdxTemp;
  guint16  rfSwStateTemp;
  guint8   sizePerIteration = 0;
  guint8   numInstalledAntModulesTemp;
  guint8   numInstalledAntModulesItr;
  guint8   numTrxDevicesTemp;
  guint8   numAntsPerTrxLayerTemp;
  guint32  bandwidth1Temp;
  guint16  numRfPathsTemp;
  gint16   ti_len;
  proto_tree* rfapi_sdk_msg_dsc = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                      sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);

  maxBeamSwitchesPerSlotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, maxBeamSwitchesPerSlot, tvb, *plen,
                      sizeof(maxBeamSwitchesPerSlotTemp), maxBeamSwitchesPerSlotTemp);
  *plen += sizeof(maxBeamSwitchesPerSlotTemp);

  minTxSlotLatencyTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, minTxSlotLatency, tvb, *plen,
                      sizeof(minTxSlotLatencyTemp), minTxSlotLatencyTemp);
  *plen += sizeof(minTxSlotLatencyTemp);

  minRxSlotLatencyTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, minRxSlotLatency, tvb, *plen,
                      sizeof(minRxSlotLatencyTemp), minRxSlotLatencyTemp);
  *plen += sizeof(minRxSlotLatencyTemp);

  numInstalledAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numInstalledAntModules, tvb, *plen,
                      sizeof(numInstalledAntModulesTemp), numInstalledAntModulesTemp);
  *plen += sizeof(numInstalledAntModulesTemp);

  for (numInstalledAntModulesItr = 0; numInstalledAntModulesItr < numInstalledAntModulesTemp;
                                                              numInstalledAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numInstalledAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    maxComponentCarriersTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, maxComponentCarriers, tvb, *plen,
                        sizeof(maxComponentCarriersTemp), maxComponentCarriersTemp);
    *plen += sizeof(maxComponentCarriersTemp);

    maxBeamsInTrxDeviceLayerTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, maxBeamsInTrxDeviceLayer, tvb, *plen,
                        sizeof(maxBeamsInTrxDeviceLayerTemp), maxBeamsInTrxDeviceLayerTemp);
    *plen += sizeof(maxBeamsInTrxDeviceLayerTemp);

    maxBeamsInTablePerLayerTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, maxBeamsInTablePerLayer, tvb, *plen,
                        sizeof(maxBeamsInTablePerLayerTemp), maxBeamsInTablePerLayerTemp);
    *plen += sizeof(maxBeamsInTablePerLayerTemp);

    minTxAntGainTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMinTxAntGain, tvb, *plen,
                       sizeof(minTxAntGainTemp), minTxAntGainTemp);
    *plen += sizeof(minTxAntGainTemp);
    maxTxAntGainTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMaxTxAntGain, tvb, *plen,
                       sizeof(maxTxAntGainTemp), maxTxAntGainTemp);
    *plen += sizeof(maxTxAntGainTemp);

    minRxAntGainTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMinRxAntGain, tvb, *plen,
                       sizeof(minRxAntGainTemp), minRxAntGainTemp);
    *plen += sizeof(minRxAntGainTemp);

    maxRxAntGainTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMaxRxAntGain, tvb, *plen,
                       sizeof(maxRxAntGainTemp), maxRxAntGainTemp);
    *plen += sizeof(maxRxAntGainTemp);

    minPerformanceTemperatureTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMinPerfTemp, tvb, *plen,
                       sizeof(minPerformanceTemperatureTemp), minPerformanceTemperatureTemp);
    *plen += sizeof(minPerformanceTemperatureTemp);

    maxPerformanceTemperatureTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMaxPerfTemp, tvb, *plen,
                       sizeof(maxPerformanceTemperatureTemp), maxPerformanceTemperatureTemp);
    *plen += sizeof(maxPerformanceTemperatureTemp);

    minOperatingTemperatureTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMinOperatingTemp, tvb, *plen,
                       sizeof(minOperatingTemperatureTemp), minOperatingTemperatureTemp);
    *plen += sizeof(minOperatingTemperatureTemp);

    maxOperatingTemperatureTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, getCapMaxOperatingTemp, tvb, *plen,
                       sizeof(maxOperatingTemperatureTemp), maxOperatingTemperatureTemp);
    *plen += sizeof(maxOperatingTemperatureTemp);

    antHardwareIdTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, getCapAntHardwareId, tvb, *plen,
                        sizeof(antHardwareIdTemp), antHardwareIdTemp);
    *plen += sizeof(antHardwareIdTemp);

    numTrxDevicesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, getnumTrxDevices, tvb, *plen,
                        sizeof(numTrxDevicesTemp), numTrxDevicesTemp);
    *plen += sizeof(numTrxDevicesTemp);

    numAntsPerTrxLayerTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, getnumAntsPerTrxLayer, tvb, *plen,
                        sizeof(numAntsPerTrxLayerTemp), numAntsPerTrxLayerTemp);
    *plen += sizeof(numAntsPerTrxLayerTemp);

    bandwidth1Temp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, bandwidth1, tvb, *plen,
                        sizeof(bandwidth1Temp), bandwidth1Temp);
    *plen += sizeof(bandwidth1Temp);

    numRfPathsTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, getnumRfPaths, tvb, *plen,
                        sizeof(numRfPathsTemp), numRfPathsTemp);
    *plen += sizeof(numRfPathsTemp);

    numBandsTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, getCapNumBands, tvb, *plen,
                        sizeof(numBandsTemp), numBandsTemp);
    *plen += sizeof(numBandsTemp);

    sizePerIteration = sizeof(band_inloop) + sizeof(minTxPower_inloop) +
                       sizeof(maxTxPower_inloop) + sizeof(minFreq_inloop) +
                       sizeof(maxFreq_inloop) + sizeof(limTxPower_inloop) +
                       sizeof(maxIbw_inloop) + sizeof(maxObw_inloop);

    for(numBandsItr = 0; numBandsItr < numBandsTemp; numBandsItr++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                           tvb, *plen, sizePerIteration,
                                           "Band[%d]", numBandsItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

      band_inloop = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, getCapBand, tvb, *plen,
                          sizeof(band_inloop), band_inloop);
      *plen += sizeof(band_inloop);

      minTxPower_inloop = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc2, getCapMinTxPower, tvb, *plen,
                         sizeof(minTxPower_inloop), minTxPower_inloop);
      *plen += sizeof(minTxPower_inloop);

      maxTxPower_inloop = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc2, getCapMaxTxPower, tvb, *plen,
                         sizeof(maxTxPower_inloop), maxTxPower_inloop);
      *plen += sizeof(maxTxPower_inloop);
      minFreq_inloop = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, getCapMinFreq, tvb, *plen,
                          sizeof(minFreq_inloop), minFreq_inloop);
      *plen += sizeof(minFreq_inloop);

      maxFreq_inloop = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, getCapMaxFreq, tvb, *plen,
                          sizeof(maxFreq_inloop), maxFreq_inloop);
      *plen += sizeof(maxFreq_inloop);

      limTxPower_inloop = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc2, getCapLimTxPower, tvb, *plen,
                         sizeof(limTxPower_inloop), limTxPower_inloop);
      *plen += sizeof(limTxPower_inloop);

      maxIbw_inloop = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, getCapMaxIbw, tvb, *plen,
                          sizeof(maxIbw_inloop), maxIbw_inloop);
      *plen += sizeof(maxIbw_inloop);

      maxObw_inloop = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, getCapMaxObw, tvb, *plen,
                          sizeof(maxObw_inloop), maxObw_inloop);
      *plen += sizeof(maxObw_inloop);
    }
    proto_item_set_len(ti, (*plen - ti_len));
  }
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
  guint32  flagsTemp;
  guint8   numAntModulesTemp;
  guint8   numAntModulesItr;
  guint8   antModIdTemp;
  proto_item* ti;
  proto_item* ti2;
  guint16 packLen;
  guint16 ti_len;
  guint8 second_half_packet;
  gint16 packs = vend_spec_len;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  if(segment == 0)
  {
    flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen, sizeof(flagsTemp), flagsTemp);
    *plen += sizeof(flagsTemp);

    numAntModulesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                        sizeof(numAntModulesTemp), numAntModulesTemp);
    *plen += sizeof(numAntModulesTemp);

    for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
    {
      ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                           tvb, *plen, 0,
                                           "AntModules[%d]", numAntModulesItr);
      rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree1);
      ti_len = *plen;

      antModIdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                          sizeof(antModIdTemp), antModIdTemp);
      *plen += sizeof(antModIdTemp);

      numBeamsTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, numBeams, tvb, *plen,
                          sizeof(numBeamsTemp), numBeamsTemp);
      *plen += sizeof(numBeamsTemp);

      numBeamsItrLoadBeam = 0;
      locationBrokenLoadBeam = NO_PARAM;
      lastParamSuccessLoadBeam = NO_PARAM;
      ifHalfBrokenLoadBeam = NO_PARAM;
      numSlotsLoadBeamG = numBeamsTemp;

      proto_item_set_len(ti2, (*plen - ti_len) +
                         (numBeamsTemp*(sizeof(newBeamIdTemp) + sizeof(oldBeamIdTemp))));
    }
  }
  else
  {
    packs += sizeof(flagsTemp) + sizeof(numAntModulesTemp) + sizeof(antModIdTemp) +
             sizeof(numBeamsTemp);
  }

  packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(numBeamsTemp)- sizeof(flagsTemp) -
          sizeof(numAntModulesTemp) - sizeof(antModIdTemp);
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
    rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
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
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, newBeamId, tvb, *plen,
                          sizeof(newBeamIdTemp)/2, newBeamIdTemp);
        *plen += sizeof(newBeamIdTemp)/2;
        ifHalfBrokenLoadBeam = NO_PARAM;
        locationBrokenLoadBeam = NO_PARAM;
      }
      else
      {
        packs -= sizeof(newBeamIdTemp);
        newBeamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, newBeamId, tvb, *plen,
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
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, oldBeamId, tvb, *plen,
                          sizeof(oldBeamIdTemp)/2, oldBeamIdTemp);
        *plen += sizeof(oldBeamIdTemp)/2;
        ifHalfBrokenLoadBeam = NO_PARAM;
        locationBrokenLoadBeam = NO_PARAM;
      }
      else
      {
        packs -= sizeof(oldBeamIdTemp);
        oldBeamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, oldBeamId, tvb, *plen,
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
dissect_rf_load_beam_table_v1_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  flagsTemp;
  guint8   numAntModulesTemp;
  guint8   numAntModulesItr;
  guint8   antModIdTemp;
  guint16  reqIdxTemp;
  guint16  numBeamsTemp;
  guint16  numBeamsItr;
  guint16  newBeamIdTemp;
  guint16  oldBeamIdTemp;
  guint16  ti_len, ti1_len;
  guint16  packs = vend_spec_len;

  proto_item* ti;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  if (segment == 0)
  {
    flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                        sizeof(flagsTemp), flagsTemp);
    *plen += sizeof(flagsTemp);

    numAntModulesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                        sizeof(numAntModulesTemp), numAntModulesTemp);
    *plen += sizeof(numAntModulesTemp);

    packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(flagsTemp) - sizeof(numAntModulesTemp);

    numAntModulesGlobalItr = 0;
    numAntModulesGlobal = numAntModulesTemp;
    numBeamsGlobalItr = MAX_NUM_BEAMS;
    numBeamsGlobal = 0;
    numTrxDeviceGlobalItr = MAX_TRX_DEVICES;
    numAntsPerTrxLayerGlobalItr = MAX_ANTS_PER_LAYER;
  }
  else
  {
    packs = packs - SIZE_OF_COMMON_MSG_HEADER - remainingBytesToBoundary;
    *plen += remainingBytesToBoundary;
  }

  for (numAntModulesItr = numAntModulesGlobalItr; numAntModulesItr < numAntModulesGlobal;
                                                  numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    if (numBeamsGlobalItr == MAX_NUM_BEAMS)
    {
      if (packs == 0)
      {
        numAntModulesGlobal = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 5;
        return;
      }

      antModIdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                          sizeof(antModIdTemp), antModIdTemp);
      *plen += sizeof(antModIdTemp);
      packs -= sizeof(antModIdTemp);

      if (packs == 0 || packs == 1)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 4;
        if (packs == 1)
        {
          remainingBytesToBoundary--;
        }
        return;
      }

      reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                          sizeof(reqIdxTemp), reqIdxTemp);
      *plen += sizeof(reqIdxTemp);
      packs -= sizeof(antModIdTemp);

      if (packs == 0 || packs == 1)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 3;
        if (packs == 1)
        {
          remainingBytesToBoundary--;
        }
        return;
      }

      numBeamsTemp = sci_tvb_get_ntohs(tvb, *plen);
      numBeamsGlobal = numBeamsTemp;
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, numBeams, tvb, *plen,
                          sizeof(numBeamsTemp), numBeamsTemp);
      *plen += sizeof(numBeamsTemp);
      packs -= sizeof(numBeamsTemp);

      numBeamsGlobalItr = 0;
    }

    for (numBeamsItr = numBeamsGlobalItr; numBeamsItr < numBeamsGlobal;
                                          numBeamsItr++, numBeamsGlobalItr++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb,
                                           *plen, 0, "Beam[%d]", numBeamsItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree2);
      ti1_len = *plen;

      if (packs == 0 || packs == 1)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        numBeamsGlobalItr = numBeamsItr;
        proto_item_set_len(ti1, (*plen - ti1_len));
        remainingBytesToBoundary = 4;
        if (packs == 1)
        {
          remainingBytesToBoundary--;
        }
        return;
      }

      newBeamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamId, tvb, *plen,
                          sizeof(newBeamIdTemp), newBeamIdTemp);
      *plen += sizeof(newBeamIdTemp);
      packs -= sizeof(newBeamIdTemp);

      if (packs == 0 || packs == 1)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        numBeamsGlobalItr = numBeamsItr;
        proto_item_set_len(ti1, (*plen - ti1_len));
        remainingBytesToBoundary = 2;
        if (packs == 1)
        {
          remainingBytesToBoundary--;
        }
        return;
      }

      oldBeamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamId, tvb, *plen,
                          sizeof(oldBeamIdTemp), oldBeamIdTemp);
      *plen += sizeof(oldBeamIdTemp);
      packs -= sizeof(oldBeamIdTemp);

      proto_item_set_len(ti1, (*plen - ti1_len));
    } // numBeamsItr
    numBeamsGlobalItr = MAX_NUM_BEAMS;

    proto_item_set_len(ti, (*plen - ti_len));
  } // numAntModulesItr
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
  guint8 slotTemp;
  guint8 scsTemp;
  guint16 frameTemp;
  guint32  exectime1;
  proto_item* ti;
  proto_item* ti1;
  proto_item* ti2;
  guint16 systemframeTemp;
  guint8 subframeTemp;
  guint16  tddSlotMaskTemp;
  guint8  numLayersTemp;
  guint8  numLayerItr;
  guint8  numSymbolItr;
  guint16  layerNumTemp;
  guint16  beamSwitchMaskTemp;
  guint16  beamIdTemp;
  guint32  flagsTemp;
  guint8   numAntModulesTemp;
  guint8   numAntModulesItr;
  guint8   antModIdTemp;
  guint16  reqIdxTemp;
  guint16  ti_len;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  proto_tree* rfapi_sdk_msg_dsc3 = NULL;
  proto_tree* rfapi_sdk_msg_dsc4 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                       tvb, *plen, sizeof(exectime1),
                                       "execTimeTx: %d",exectime1);
  rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

  frameTemp = sci_tvb_get_ntohs(tvb, *plen);
  systemframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, systemframe, tvb, *plen,
                      sizeof(systemframeTemp), systemframeTemp);

  subframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, subframe, tvb, *plen,
                      sizeof(subframeTemp), subframeTemp);
  *plen += sizeof(frameTemp);

  slotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, slot1, tvb, *plen,
                      sizeof(slotTemp), slotTemp);
  *plen += sizeof(slotTemp);

  scsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, scs, tvb, *plen,
                      sizeof(scsTemp), scsTemp);
  *plen += sizeof(scsTemp);

  exectime1 = sci_tvb_get_ntohl(tvb, *plen);
  ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                       tvb, *plen, sizeof(exectime1),
                                       "execTimeRx: %d",exectime1);
  rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

  frameTemp = sci_tvb_get_ntohs(tvb, *plen);
  systemframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, systemframe, tvb, *plen,
                      sizeof(systemframeTemp), systemframeTemp);

  subframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, subframe, tvb, *plen,
                      sizeof(subframeTemp), subframeTemp);
  *plen += sizeof(frameTemp);

  slotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, slot1, tvb, *plen,
                      sizeof(slotTemp), slotTemp);
  *plen += sizeof(slotTemp);

  scsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc2, scs, tvb, *plen,
                      sizeof(scsTemp), scsTemp);
  *plen += sizeof(scsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    tddSlotMaskTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, tddSlotMaskTx, tvb, *plen,
                        sizeof(tddSlotMaskTemp), tddSlotMaskTemp);
    *plen += sizeof(tddSlotMaskTemp);

    tddSlotMaskTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, tddSlotMaskRx, tvb, *plen,
                        sizeof(tddSlotMaskTemp), tddSlotMaskTemp);
    *plen += sizeof(tddSlotMaskTemp);

    numLayersTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numLayers, tvb, *plen,
                        sizeof(numLayersTemp), numLayersTemp);
    *plen += sizeof(numLayersTemp);

    for (numLayerItr = 0; numLayerItr < numLayersTemp; numLayerItr++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                           tvb, *plen, SIZE_OF_DATA_PER_LAYER,
                                           "Layer[%d]",numLayerItr);
      rfapi_sdk_msg_dsc3 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

      layerNumTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc3, layerNum, tvb, *plen,
                          sizeof(layerNumTemp), layerNumTemp);
      *plen += sizeof(layerNumTemp);

      beamSwitchMaskTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc3, beamSwitchMaskTx, tvb, *plen,
                          sizeof(beamSwitchMaskTemp), beamSwitchMaskTemp);
      *plen += sizeof(beamSwitchMaskTemp);

      beamSwitchMaskTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc3, beamSwitchMaskRx, tvb, *plen,
                          sizeof(beamSwitchMaskTemp), beamSwitchMaskTemp);
      *plen += sizeof(beamSwitchMaskTemp);

      for (numSymbolItr = 0; numSymbolItr < NUM_SYMBOLS_PER_SLOT; numSymbolItr++)
      {
        ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc3, proto_rfapi_sdk,
                                             tvb, *plen, SIZE_OF_DATA_PER_SLOT,
                                             "symbol[%d]",numSymbolItr);
        rfapi_sdk_msg_dsc4 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree1);

        beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc4, beamIdTx, tvb, *plen,
                            sizeof(beamIdTemp), beamIdTemp);
        *plen += sizeof(beamIdTemp);

        beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc4, beamIdRx, tvb, *plen,
                            sizeof(beamIdTemp), beamIdTemp);
        *plen += sizeof(beamIdTemp);
      }
    }

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static guint16
get_correct_pack_length_set_beam()
{
  /*packet_size_till_ith_from_last is the sum of size of elements in set beam
    starting from last element to ith element.
    NOTE: The first and second parameter are 1 to many.  Just return the
          number of bytes for the many. */
  guint16 packet_size_till_ith_from_last[10] = {0,12,12,12,11,10,8,6,4,2};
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
  guint16 numBeamsItr;
  guint16 numTrxDevicesItr;
  guint16 numAntsPerTrxLayerItr;
  guint16 beamIdTemp;
  gint16  txPowerAdjTemp;
  guint8  trxDeviceNumTemp;
  guint8  antElementTemp;
  gint16  onOffTemp;
  guint16 rxPhaseTemp;
  gint16  rxGainTemp;
  guint16 txPhaseTemp;
  guint16 packLen;
  gint16  txGainTemp;
  guint8  second_half_packet;
  gint16  a = 0;
  proto_item* ti;
  proto_item* ti1;
  proto_item* ti2;
  guint32 flagsTemp;
  guint8  numAntModulesTemp;
  guint8  numAntModulesItr;
  guint8  antModIdTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  proto_tree* rfapi_sdk_msg_dsc3 = NULL;
  guint16 packs = vend_spec_len;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  if(segment == 0)
  {
    flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                        sizeof(flagsTemp), flagsTemp);
    *plen += sizeof(flagsTemp);

    numAntModulesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                        sizeof(numAntModulesTemp), numAntModulesTemp);
    *plen += sizeof(numAntModulesTemp);

    for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
    {
      ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                           tvb, *plen, 0,
                                           "AntModules[%d]", numAntModulesItr);
      rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree1);

      antModIdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                          sizeof(antModIdTemp), antModIdTemp);
      *plen += sizeof(antModIdTemp);
    }
    num_beams_set = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numBeams, tvb, *plen,
                        sizeof(num_beams_set), num_beams_set);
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
    packs += (sizeof(flagsTemp) + sizeof(numAntModulesTemp) + sizeof(antModIdTemp) +
              sizeof(num_beams_set));
  }
  packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(flagsTemp) - sizeof(numAntModulesTemp) -
          sizeof(antModIdTemp) - sizeof(num_beams_set);
  for (numBeamsItr = num_beamst_global; numBeamsItr < num_beams_set && packs > 0;
       numBeamsItr++)
  {
    packLen =  sizeof(beamIdTemp) + sizeof(txPowerAdjTemp);
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb,
                                        *plen, packLen, "Beam[%d]", numBeamsItr);
    rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    if(location_broken == NO_PARAM || location_broken == FIRST_PARAM)
    {
      if(packs - (guint16)sizeof(beamIdTemp) < 0 && packs != 0)
      {
        location_broken = FIRST_PARAM;
        if_half_broken = PARAM_IS_BROKEN;
        first_half_packet = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(beamIdTemp) && (location_broken == FIRST_PARAM
          || location_broken == NO_PARAM))
      {
        if(if_half_broken)
        {
          packs -= sizeof(beamIdTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          beamIdTemp = 0;
          beamIdTemp = beamIdTemp | second_half_packet;
          beamIdTemp = (beamIdTemp << SECOND_HALF_PACKET_BITS) | (first_half_packet);
          proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamId, tvb, *plen,
                              sizeof(beamIdTemp)/2, beamIdTemp);
          *plen += sizeof(beamIdTemp)/2;
          if_half_broken = NO_PARAM;
          location_broken = NO_PARAM;
        }
        else
        {
          packs -= sizeof(beamIdTemp);
          beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamId, tvb, *plen,
                              sizeof(beamIdTemp), beamIdTemp);
          last_param_success = FIRST_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(beamIdTemp);
        }
      }
    }

    if(location_broken == NO_PARAM || location_broken == SECOND_PARAM)
    {
      if(packs - (guint16)sizeof(txPowerAdjTemp) < 0 && packs != 0)
      {
        location_broken = SECOND_PARAM;
        if_half_broken = PARAM_IS_BROKEN;
        first_half_packet = tvb_get_guint8(tvb, *plen);
        return ;
      }
      if(packs >= sizeof(txPowerAdjTemp) && (location_broken == SECOND_PARAM
          || location_broken == NO_PARAM))
      {
        if(if_half_broken)
        {
          packs -= sizeof(txPowerAdjTemp)/2;
          second_half_packet = tvb_get_guint8(tvb, *plen);
          txPowerAdjTemp = 0;
          txPowerAdjTemp = txPowerAdjTemp | second_half_packet;
          a = (short)txPowerAdjTemp;
          txPowerAdjTemp = (txPowerAdjTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
          proto_tree_add_int(rfapi_sdk_msg_dsc2, txPowerAdj, tvb, *plen,
                              sizeof(txPowerAdjTemp)/2, a);
          *plen += sizeof(txPowerAdjTemp)/2;
          if_half_broken = NO_PARAM;
          location_broken = NO_PARAM;
        }
        else
        {
          packs -= sizeof(txPowerAdjTemp);
          txPowerAdjTemp = sci_tvb_get_ntohs(tvb, *plen);
          a = (short)txPowerAdjTemp;
          proto_tree_add_int(rfapi_sdk_msg_dsc2, txPowerAdj, tvb, *plen,
                              sizeof(txPowerAdjTemp), a);
          last_param_success = SECOND_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(txPowerAdjTemp);
        }
      }
    }
    for (numTrxDevicesItr = num_trx_devices_global;
         numTrxDevicesItr < MAX_TRX_DEVICES && packs > 0;
         numTrxDevicesItr++)
    {
      for (numAntsPerTrxLayerItr = num_ants_per_trx_layer_global;
           numAntsPerTrxLayerItr < MAX_ANTS_PER_LAYER && packs > 0;
           numAntsPerTrxLayerItr++)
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
        ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc2,
                proto_rfapi_sdk, tvb, *plen, packLen, "TrxDevices[%d]"
                " AntsPerTrxLayer[%d]", numTrxDevicesItr, numAntsPerTrxLayerItr);
        rfapi_sdk_msg_dsc3 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree2);
        num_beamst_global = numBeamsItr;
        num_trx_devices_global = numTrxDevicesItr;
        num_ants_per_trx_layer_global = numAntsPerTrxLayerItr;
        if(packs - (guint16)sizeof(trxDeviceNumTemp) < 0 && packs != 0)
        {
          location_broken = THIRD_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(trxDeviceNumTemp) && (location_broken == THIRD_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(trxDeviceNumTemp);
          trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, trxDeviceNum, tvb, *plen,
                              sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
          last_param_success = THIRD_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(trxDeviceNumTemp);
        }
        if(packs - (guint16)sizeof(antElementTemp) < 0 && packs != 0)
        {
          location_broken = FOURTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(antElementTemp) && (location_broken == FOURTH_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(antElementTemp);
          antElementTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, antElement, tvb, *plen,
                              sizeof(antElementTemp), antElementTemp);
          last_param_success = FOURTH_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(antElementTemp);
        }
        if(packs - (guint16)sizeof(onOffTemp) < 0 && packs != 0)
        {
          location_broken = FIFTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(onOffTemp) && (location_broken == FIFTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(onOffTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            onOffTemp = 0;
            onOffTemp = onOffTemp | second_half_packet;
            onOffTemp = (onOffTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)onOffTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc3, on_off, tvb, *plen,
                               sizeof(onOffTemp)/2, a);
            *plen += sizeof(onOffTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(onOffTemp);
            onOffTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)onOffTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc3, on_off, tvb, *plen,
                               sizeof(onOffTemp), a);
            last_param_success = FIFTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(onOffTemp);
          }
        }
        if(packs - (guint16)sizeof(rxPhaseTemp) < 0 && packs != 0)
        {
          location_broken = SIXTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxPhaseTemp) && (location_broken == SIXTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxPhaseTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxPhaseTemp = 0;
            rxPhaseTemp = rxPhaseTemp | second_half_packet;
            rxPhaseTemp = (rxPhaseTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc3, rxPhase, tvb, *plen,
                                sizeof(rxPhaseTemp)/2, rxPhaseTemp);
            *plen += sizeof(rxPhaseTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxPhaseTemp);
            rxPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc3, rxPhase, tvb, *plen,
                                sizeof(rxPhaseTemp), rxPhaseTemp);
            last_param_success = SIXTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxPhaseTemp);
          }
        }
        if(packs - (guint16)sizeof(rxGainTemp) < 0 && packs != 0)
        {
          location_broken = SEVENTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxGainTemp) && (location_broken == SEVENTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxGainTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxGainTemp = 0;
            rxGainTemp = rxGainTemp | second_half_packet;
            rxGainTemp = (rxGainTemp << SECOND_HALF_PACKET_BITS) | (first_half_packet);
            a = (short)rxGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc3, rxGain, tvb, *plen,
                               sizeof(rxGainTemp)/2, a);
            *plen += sizeof(rxGainTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxGainTemp);
            rxGainTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc3, rxGain, tvb, *plen,
                               sizeof(rxGainTemp), a);
            last_param_success = SEVENTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxGainTemp);
          }
        }

        if(packs - (guint16)sizeof(txPhaseTemp) < 0 && packs != 0)
        {
          location_broken = EIGHTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(txPhaseTemp) && (location_broken == EIGHTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txPhaseTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txPhaseTemp = 0;
            txPhaseTemp = txPhaseTemp | second_half_packet;
            txPhaseTemp = (txPhaseTemp << SECOND_HALF_PACKET_BITS) | (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhase, tvb, *plen,
                                sizeof(txPhaseTemp)/2, txPhaseTemp);
            *plen += sizeof(txPhaseTemp)/2;
            location_broken = NO_PARAM;
            if_half_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txPhaseTemp);
            txPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhase, tvb, *plen,
                                sizeof(txPhaseTemp), txPhaseTemp);
            last_param_success = EIGHTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txPhaseTemp);
          }
        }
        if(packs - (guint16)sizeof(txGainTemp) < 0 && packs != 0)
        {
          location_broken = NINETH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(txGainTemp) && (location_broken == NINETH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txGainTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txGainTemp = 0;
            txGainTemp = txGainTemp | second_half_packet;
            txGainTemp = (txGainTemp << SECOND_HALF_PACKET_BITS) | (first_half_packet);
            a = (short)txGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc3, txGain, tvb, *plen,
                               sizeof(txGainTemp)/2, a);
            *plen += sizeof(txGainTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txGainTemp);
            txGainTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)txGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc3, txGain, tvb, *plen,
                               sizeof(txGainTemp), a);
            last_param_success = NINETH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txGainTemp);
          }
        }
        if(packs - (guint16)sizeof(trxDeviceNumTemp) < 0 && packs != 0)
        {
          location_broken = THIRD_PARAM;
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
    /* Check if the segment ended on a beam boundary. */
    if(numTrxDevicesItr == MAX_TRX_DEVICES &&
       numAntsPerTrxLayerItr == MAX_ANTS_PER_LAYER)
    {
      location_broken = FIRST_PARAM;
    }
    else
    {
      location_broken = THIRD_PARAM;
    }
  }
}

static void
dissect_rf_set_beam_table_v1_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  flagsTemp;
  guint8   numAntModulesTemp;
  guint8   numAntModulesItr;
  guint8   antModIdTemp;
  guint16  reqIdxTemp;
  guint16  numBeamsTemp;
  guint16  numBeamsItr;
  guint16  beamIdTemp;
  gint16   txPowerAdjTemp;
  guint8   numTrxDevicesItr;
  guint8   numAntsPerTrxLayerItr;
  guint8   trxDeviceNumTemp;
  guint8   antElementTemp;
  guint16  onOffTemp;
  guint16  rxPhaseTemp;
  gint16   rxGainTemp;
  guint16  txPhaseTemp;
  gint16   txGainTemp;
  guint16  ti_len, ti1_len, ti2_len;
  guint16  packs = vend_spec_len;

  proto_item* ti;
  proto_item* ti1;
  proto_item* ti2;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  proto_tree* rfapi_sdk_msg_dsc3 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  if (segment == 0)
  {
    flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                        sizeof(flagsTemp), flagsTemp);
    *plen += sizeof(flagsTemp);

    numAntModulesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                        sizeof(numAntModulesTemp), numAntModulesTemp);
    *plen += sizeof(numAntModulesTemp);

    packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(flagsTemp) - sizeof(numAntModulesTemp);

    numAntModulesGlobalItr = 0;
    numAntModulesGlobal = numAntModulesTemp;
    numBeamsGlobalItr = MAX_NUM_BEAMS;
    numBeamsGlobal = 0;
    numTrxDeviceGlobalItr = MAX_TRX_DEVICES;
    numAntsPerTrxLayerGlobalItr = MAX_ANTS_PER_LAYER;
  }
  else {
    packs = packs - SIZE_OF_COMMON_MSG_HEADER - remainingBytesToBoundary;
    *plen += remainingBytesToBoundary;
  }

  for (numAntModulesItr = numAntModulesGlobalItr; numAntModulesItr < numAntModulesGlobal;
                                                  numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    if (numBeamsGlobalItr == MAX_NUM_BEAMS) {
      if (packs == 0) {
        numAntModulesGlobal = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 5;
        return;
      }

      antModIdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                          sizeof(antModIdTemp), antModIdTemp);
      *plen += sizeof(antModIdTemp);
      packs -= sizeof(antModIdTemp);

      if (packs == 0 || packs == 1) {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 4;
        if (packs == 1) {
          remainingBytesToBoundary--;
        }
        return;
      }

      reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                          sizeof(reqIdxTemp), reqIdxTemp);
      *plen += sizeof(reqIdxTemp);
      packs -= sizeof(reqIdxTemp);

      if (packs == 0 || packs == 1) {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 3;
        if (packs == 1) {
          remainingBytesToBoundary--;
        }
        return;
      }

      numBeamsTemp = sci_tvb_get_ntohs(tvb, *plen);
      numBeamsGlobal = numBeamsTemp;
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, numBeams, tvb, *plen,
                          sizeof(numBeamsTemp), numBeamsTemp);
      *plen += sizeof(numBeamsTemp);
      packs -= sizeof(numBeamsTemp);

      numBeamsGlobalItr = 0;
    }

    for (numBeamsItr = numBeamsGlobalItr; numBeamsItr < numBeamsGlobal;
                                          numBeamsItr++, numBeamsGlobalItr++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb,
                                           *plen, 0, "Beam[%d]", numBeamsItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree2);
      ti1_len = *plen;

      if (numTrxDeviceGlobalItr == MAX_TRX_DEVICES &&
        numAntsPerTrxLayerGlobalItr == MAX_ANTS_PER_LAYER) {
        if (packs == 0 || packs == 1) {
          numAntModulesGlobalItr = numAntModulesItr;
          numBeamsGlobalItr = numBeamsItr;
          proto_item_set_len(ti1, (*plen - ti1_len));
          remainingBytesToBoundary = 4;
          if (packs == 1) {
            remainingBytesToBoundary--;
          }
          return;
        }

        beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamId, tvb, *plen,
                            sizeof(beamIdTemp), beamIdTemp);
        *plen += sizeof(beamIdTemp);
        packs -= sizeof(beamIdTemp);

        if (packs == 0 || packs == 1) {
          numAntModulesGlobalItr = numAntModulesItr;
          numBeamsGlobalItr = numBeamsItr;
          proto_item_set_len(ti1, (*plen - ti1_len));
          remainingBytesToBoundary = 2;
          if (packs == 1) {
            remainingBytesToBoundary--;
          }
          return;
        }

        txPowerAdjTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_int(rfapi_sdk_msg_dsc2, txPowerAdj, tvb, *plen,
                           sizeof(txPowerAdjTemp), txPowerAdjTemp);
        *plen += sizeof(txPowerAdjTemp);
        packs -= sizeof(txPowerAdjTemp);

        numTrxDeviceGlobalItr = 0;
        numAntsPerTrxLayerGlobalItr = 0;
      }

      for (numTrxDevicesItr = numTrxDeviceGlobalItr;
           numTrxDevicesItr < MAX_TRX_DEVICES; numTrxDevicesItr++)
      {
        for (numAntsPerTrxLayerItr = numAntsPerTrxLayerGlobalItr;
             numAntsPerTrxLayerItr < MAX_ANTS_PER_LAYER; numAntsPerTrxLayerItr++)
        {
          ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc2,
                                               proto_rfapi_sdk, tvb, *plen, 0, "TrxDevices[%d]"
                                               " AntsPerTrxLayer[%d]", numTrxDevicesItr,
                                               numAntsPerTrxLayerItr);
          rfapi_sdk_msg_dsc3 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree3);
          ti2_len = *plen;

          if (packs == 0) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 12;
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1)) {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, trxDeviceNum, tvb, *plen,
                              sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
          *plen += sizeof(trxDeviceNumTemp);
          packs -= sizeof(trxDeviceNumTemp);

          if (packs == 0) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            proto_item_set_len(ti2, 3);
            remainingBytesToBoundary = 11;
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1)) {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          antElementTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, antElement, tvb, *plen,
                              sizeof(antElementTemp), antElementTemp);
          *plen += sizeof(antElementTemp);
          packs -= sizeof(antElementTemp);

          if (packs == 0 || packs == 1) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 10;
            if (packs == 1) {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1)) {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          onOffTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, on_off, tvb, *plen,
                              sizeof(onOffTemp), onOffTemp);
          *plen += sizeof(onOffTemp);
          packs -= sizeof(onOffTemp);

          if (packs == 0 || packs == 1) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 8;
            if (packs == 1) {
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1)) {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          rxPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, rxPhase, tvb, *plen,
                              sizeof(rxPhaseTemp), rxPhaseTemp);
          *plen += sizeof(rxPhaseTemp);
          packs -= sizeof(rxPhaseTemp);

          if (packs == 0 || packs == 1) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 6;
            if (packs == 1) {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1)) {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          rxGainTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_int(rfapi_sdk_msg_dsc3, rxGain, tvb, *plen,
                             sizeof(rxGainTemp), rxGainTemp);
          *plen += sizeof(rxGainTemp);
          packs -= sizeof(rxGainTemp);

          if (packs == 0 || packs == 1) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 4;
            if (packs == 1) {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1)) {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          txPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhase, tvb, *plen,
                              sizeof(txPhaseTemp), txPhaseTemp);
          *plen += sizeof(txPhaseTemp);
          packs -= sizeof(txPhaseTemp);

          if (packs == 0 || packs == 1) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 2;
            if (packs == 1) {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1)) {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          txGainTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_int(rfapi_sdk_msg_dsc3, txGain, tvb, *plen,
                             sizeof(txGainTemp), txGainTemp);
          *plen += sizeof(txGainTemp);
          packs -= sizeof(txGainTemp);

          numAntsPerTrxLayerGlobalItr = 0;
          proto_item_set_len(ti2, (*plen - ti2_len));
        } // numAntsPerTrxLayerItr

        numTrxDeviceGlobalItr = 0;
        proto_item_set_len(ti1, (*plen - ti1_len));
      } // numTrxDevicesItr
      numAntsPerTrxLayerGlobalItr = MAX_ANTS_PER_LAYER;
      numTrxDeviceGlobalItr = MAX_TRX_DEVICES;

      proto_item_set_len(ti, (*plen - ti_len));
    } // numBeamsItr
    numBeamsGlobalItr = MAX_NUM_BEAMS;

  } // numAntModulesItr
}

static void
dissect_rf_get_wbrssi_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_get_tssi_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_get_tx_power_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_set_slot_config_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_trx_device_ctrl_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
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
dissect_rf_get_beam_table_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32     flagsTemp;
  guint8      numAntModulesTemp;
  guint8      antModIdTemp;
  guint16     reqIdxTemp;
  guint8      numAntModulesItr;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, sizeof(antModIdTemp),
                                        "AntModuleId[%d]", numAntModulesItr);

    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);
  }
}

static void
dissect_rf_get_beam_table_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 numBeamsItr;
  guint16 numTrxDevicesItr;
  guint16 numAntsPerTrxLayerItr;
  guint16 beamIdTemp;
  guint8 trxDeviceNumTemp;
  guint8 antElementTemp;
  guint16 CodebookIdxTemp;
  gint16 onOffTemp;
  guint16 rxPhaseTemp;
  gint16 rxGainTemp;
  guint16 txPhaseTemp;
  guint16 packLen;
  gint16 txGainTemp;
  guint32 statusTemp;
  guint8 second_half_packet;
  gint16 a = 0;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  gint16 packs = vend_spec_len;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statusTemp),
                        statusTemp);
    *plen += sizeof(statusTemp);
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
    packs += sizeof(statusTemp) + sizeof(num_beams_get);
  }
  packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(statusTemp) - sizeof(num_beams_get);
  packLen = SIZE_PER_ITR_GET_BEAM_RSP;
  for (numBeamsItr = num_beamst_global; numBeamsItr < num_beams_get; numBeamsItr++)
  {
    for (numTrxDevicesItr = num_trx_devices_global; numTrxDevicesItr < MAX_TRX_DEVICES &&
         packs > 0; numTrxDevicesItr++)
    {
      for (numAntsPerTrxLayerItr = num_ants_per_trx_layer_global;
           numAntsPerTrxLayerItr < MAX_ANTS_PER_LAYER && packs > 0; numAntsPerTrxLayerItr++)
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
                                      tvb, *plen, packLen,
                                      "Beam[%d] TrxDevice[%d] AntsPerTrxLayer[%d]",
                                      numBeamsItr, numTrxDevicesItr, numAntsPerTrxLayerItr);
        rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
        num_beamst_global = numBeamsItr;
        num_trx_devices_global = numTrxDevicesItr;
        num_ants_per_trx_layer_global = numAntsPerTrxLayerItr;
        if(packs - (gint16)sizeof(beamIdTemp) < 0 && packs != 0)
        {
          location_broken = FIRST_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(beamIdTemp) && (location_broken == FIRST_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(beamIdTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            beamIdTemp = 0;
            beamIdTemp = beamIdTemp | second_half_packet;
            beamIdTemp = (beamIdTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, beamId, tvb, *plen,
                                sizeof(beamIdTemp)/2, beamIdTemp);
            *plen += sizeof(beamIdTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(beamIdTemp);
            beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, beamId, tvb, *plen,
                                sizeof(beamIdTemp), beamIdTemp);
            last_param_success = FIRST_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(beamIdTemp);
          }
        }
        if(packs - (gint16)sizeof(CodebookIdxTemp) < 0 && packs != 0)
        {
          location_broken = SECOND_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(CodebookIdxTemp) && (location_broken == SECOND_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(CodebookIdxTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            CodebookIdxTemp = 0;
            CodebookIdxTemp = CodebookIdxTemp | second_half_packet;
            CodebookIdxTemp = (CodebookIdxTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, CodebookIdx, tvb, *plen,
                                sizeof(CodebookIdxTemp)/2, CodebookIdxTemp);
            *plen += sizeof(CodebookIdxTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(CodebookIdxTemp);
            CodebookIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, CodebookIdx, tvb, *plen,
                                sizeof(CodebookIdxTemp), CodebookIdxTemp);
            last_param_success = SECOND_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(CodebookIdxTemp);
          }
        }
        if(packs - sizeof(trxDeviceNumTemp) < 0 && packs != 0)
        {
          location_broken = THIRD_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(trxDeviceNumTemp) && (location_broken == THIRD_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(trxDeviceNumTemp);
          trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, trxDeviceNum, tvb, *plen,
                              sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
          last_param_success = THIRD_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(trxDeviceNumTemp);
        }
        if(packs - (gint16)sizeof(antElementTemp) < 0 && packs != 0)
        {
          location_broken = FOURTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(antElementTemp) && (location_broken == FOURTH_PARAM
           || location_broken == NO_PARAM))
        {
          packs -= sizeof(antElementTemp);
          antElementTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, antElement, tvb, *plen,
                              sizeof(antElementTemp), antElementTemp);
          last_param_success = FOURTH_PARAM;
          location_broken = NO_PARAM;
          *plen += sizeof(antElementTemp);
        }
        if(packs - (gint16)sizeof(onOffTemp) < 0 && packs != 0)
        {
          location_broken = FIFTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(onOffTemp) && (location_broken == FIFTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(onOffTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            onOffTemp = 0;
            onOffTemp = onOffTemp | second_half_packet;
            onOffTemp = (onOffTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)onOffTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, on_off, tvb, *plen, sizeof(onOffTemp)/2, a);
            *plen += sizeof(onOffTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(onOffTemp);
            onOffTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)onOffTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, on_off, tvb, *plen, sizeof(onOffTemp), a);
            last_param_success = FIFTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(onOffTemp);
          }
        }
        if(packs - (gint16)sizeof(rxPhaseTemp) < 0 && packs != 0)
        {
          location_broken = SIXTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxPhaseTemp) && (location_broken == SIXTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxPhaseTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxPhaseTemp = 0;
            rxPhaseTemp = rxPhaseTemp | second_half_packet;
            rxPhaseTemp = (rxPhaseTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxPhase, tvb, *plen,
                                sizeof(rxPhaseTemp)/2, rxPhaseTemp);
            *plen += sizeof(rxPhaseTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxPhaseTemp);
            rxPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxPhase, tvb, *plen,
                                sizeof(rxPhaseTemp), rxPhaseTemp);
            last_param_success = SIXTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxPhaseTemp);
          }
        }
        if(packs - (gint16)sizeof(rxGainTemp) < 0 && packs != 0)
        {
          location_broken = SEVENTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxGainTemp) && (location_broken == SEVENTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(rxGainTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxGainTemp = 0;
            rxGainTemp = rxGainTemp | second_half_packet;
            rxGainTemp = (rxGainTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)rxGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, rxGain, tvb, *plen, sizeof(rxGainTemp)/2, a);
            *plen += sizeof(rxGainTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxGainTemp);
            rxGainTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, rxGain, tvb, *plen, sizeof(rxGainTemp), a);
            last_param_success = SEVENTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(rxGainTemp);
          }
        }
        if(packs - (gint16)sizeof(txPhaseTemp) < 0 && packs != 0)
        {
          location_broken = EIGHTH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }

        if(packs >= sizeof(txPhaseTemp) && (location_broken == EIGHTH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txPhaseTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txPhaseTemp = 0;
            txPhaseTemp = txPhaseTemp | second_half_packet;
            txPhaseTemp = (txPhaseTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, txPhase, tvb, *plen,
                                sizeof(txPhaseTemp)/2, txPhaseTemp);
            *plen += sizeof(txPhaseTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txPhaseTemp);
            txPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, txPhase, tvb, *plen,
                                sizeof(txPhaseTemp), txPhaseTemp);
            last_param_success = EIGHTH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txPhaseTemp);
          }
        }
        if(packs - (gint16)sizeof(txGainTemp) < 0 && packs != 0)
        {
          location_broken = NINETH_PARAM;
          if_half_broken = PARAM_IS_BROKEN;
          first_half_packet = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(txGainTemp) && (location_broken == NINETH_PARAM
           || location_broken == NO_PARAM))
        {
          if(if_half_broken)
          {
            packs -= sizeof(txGainTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            txGainTemp = 0;
            txGainTemp = txGainTemp | second_half_packet;
            txGainTemp = (txGainTemp << SECOND_HALF_PACKET_BITS)| (first_half_packet);
            a = (short)txGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, txGain, tvb, *plen, sizeof(txGainTemp)/2, a);
            *plen += sizeof(txGainTemp)/2;
            if_half_broken = NO_PARAM;
            location_broken = NO_PARAM;
          }
          else
          {
            packs -= sizeof(txGainTemp);
            txGainTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)txGainTemp;
            proto_tree_add_int(rfapi_sdk_msg_dsc1, txGain, tvb, *plen, sizeof(txGainTemp), a);
            last_param_success = NINETH_PARAM;
            location_broken = NO_PARAM;
            *plen += sizeof(txGainTemp);
          }
        }
        if(packs - (gint16)sizeof(beamIdTemp) < 0 && packs != 0)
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

static void
dissect_rf_get_beam_table_v1_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  flagsTemp;
  guint32  statusTemp;
  guint8   numAntModulesTemp;
  guint8   numAntModulesItr;
  guint8   antModIdTemp;
  guint16  reqIdxTemp;
  guint16  rfSwStateTemp;
  guint16  numBeamsTemp;
  guint16  numBeamsItr;
  guint16  beamIdTemp;
  guint16  codebookIdxTemp;
  gint16   txPowerAdjTemp;
  guint8   numTrxDevicesItr;
  guint8   numAntsPerTrxLayerItr;
  guint8   trxDeviceNumTemp;
  guint8   antElementTemp;
  guint16  onOffTemp;
  guint16  rxPhaseTemp;
  gint16   rxGainTemp;
  guint16  txPhaseTemp;
  gint16   txGainTemp;
  guint16  ti_len, ti1_len, ti2_len;
  guint16  packs = vend_spec_len;

  proto_item* ti;
  proto_item* ti1;
  proto_item* ti2;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  proto_tree* rfapi_sdk_msg_dsc3 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  if (segment == 0)
  {
    flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                        sizeof(flagsTemp), flagsTemp);
    *plen += sizeof(flagsTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    numAntModulesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                        sizeof(numAntModulesTemp), numAntModulesTemp);
    *plen += sizeof(numAntModulesTemp);

    packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(flagsTemp) - sizeof(numAntModulesTemp) -
                    sizeof(statusTemp);

    numAntModulesGlobalItr = 0;
    numAntModulesGlobal = numAntModulesTemp;
    numBeamsGlobalItr = MAX_NUM_BEAMS;
    numBeamsGlobal = 0;
    numTrxDeviceGlobalItr = MAX_TRX_DEVICES;
    numAntsPerTrxLayerGlobalItr = MAX_ANTS_PER_LAYER;
    remainingBytesToBoundary = 0;
  }
  else
  {
    packs = packs - SIZE_OF_COMMON_MSG_HEADER - remainingBytesToBoundary;
    *plen += remainingBytesToBoundary;
  }

  for (numAntModulesItr = numAntModulesGlobalItr; numAntModulesItr < numAntModulesGlobal;
                                                  numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    if (numBeamsGlobalItr == MAX_NUM_BEAMS)
    {
      if (packs == 0)
      {
        numAntModulesGlobal = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 11;
        return;
      }

      antModIdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                          sizeof(antModIdTemp), antModIdTemp);
      *plen += sizeof(antModIdTemp);
      packs -= sizeof(antModIdTemp);

      if (packs < 4)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 10;
        if (packs != 0)
        {
          remainingBytesToBoundary -= packs;
        }
        return;
      }

      statusTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                          sizeof(statusTemp), statusTemp);
      *plen += sizeof(statusTemp);
      packs -= sizeof(statusTemp);

      if (packs == 0 || packs == 1)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 6;
        if (packs != 0) {
          remainingBytesToBoundary -= packs;
        }
        return;
      }

      rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                          sizeof(rfSwStateTemp), rfSwStateTemp);
      *plen += sizeof(rfSwStateTemp);
      packs -= sizeof(rfSwStateTemp);

      if (packs == 0 || packs == 1)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 4;
        if (packs != 0)
        {
          remainingBytesToBoundary -= packs;
        }
        return;
      }

      reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                          sizeof(reqIdxTemp), reqIdxTemp);
      *plen += sizeof(reqIdxTemp);
      packs -= sizeof(reqIdxTemp);

      if (packs == 0 || packs == 1)
      {
        numAntModulesGlobalItr = numAntModulesItr;
        proto_item_set_len(ti, (*plen - ti_len));
        remainingBytesToBoundary = 2;
        if (packs != 0)
        {
          remainingBytesToBoundary -= packs;
        }
        return;
      }

      numBeamsTemp = sci_tvb_get_ntohs(tvb, *plen);
      numBeamsGlobal = numBeamsTemp;
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, numBeams, tvb, *plen,
                          sizeof(numBeamsTemp), numBeamsTemp);
      *plen += sizeof(numBeamsTemp);
      packs -= sizeof(numBeamsTemp);

      numBeamsGlobalItr = 0;
    }

    for (numBeamsItr = numBeamsGlobalItr; numBeamsItr < numBeamsGlobal;
                                          numBeamsItr++, numBeamsGlobalItr++)
    {
      ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb,
                                           *plen, 0, "Beam[%d]", numBeamsItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree2);
      ti1_len = *plen;

      if (numTrxDeviceGlobalItr == MAX_TRX_DEVICES &&
          numAntsPerTrxLayerGlobalItr == MAX_ANTS_PER_LAYER)
      {
        if (packs == 0 || packs == 1)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          numBeamsGlobalItr = numBeamsItr;
          proto_item_set_len(ti1, (*plen - ti1_len));
          remainingBytesToBoundary = 6;
          if (packs == 1) {
            remainingBytesToBoundary--;
          }
          return;
        }

        beamIdTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, beamId, tvb, *plen,
                            sizeof(beamIdTemp), beamIdTemp);
        *plen += sizeof(beamIdTemp);
        packs -= sizeof(beamIdTemp);

        if (packs == 0 || packs == 1)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          numBeamsGlobalItr = numBeamsItr;
          proto_item_set_len(ti1, (*plen - ti1_len));
          remainingBytesToBoundary = 4;
          if (packs == 1) {
            remainingBytesToBoundary--;
          }
          return;
        }

        codebookIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc2, CodebookIdx, tvb, *plen,
                            sizeof(codebookIdxTemp), codebookIdxTemp);
        *plen += sizeof(codebookIdxTemp);
        packs -= sizeof(codebookIdxTemp);

        if (packs == 0 || packs == 1)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          numBeamsGlobalItr = numBeamsItr;
          proto_item_set_len(ti1, (*plen - ti1_len));
          remainingBytesToBoundary = 2;
          if (packs == 1) {
            remainingBytesToBoundary--;
          }
          return;
        }

        txPowerAdjTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_int(rfapi_sdk_msg_dsc2, txPowerAdj, tvb, *plen,
                           sizeof(txPowerAdjTemp), txPowerAdjTemp);
        *plen += sizeof(txPowerAdjTemp);
        packs -= sizeof(txPowerAdjTemp);

        numTrxDeviceGlobalItr = 0;
        numAntsPerTrxLayerGlobalItr = 0;
      }

      for (numTrxDevicesItr = numTrxDeviceGlobalItr; numTrxDevicesItr < MAX_TRX_DEVICES;
                                                     numTrxDevicesItr++)
      {
        for (numAntsPerTrxLayerItr = numAntsPerTrxLayerGlobalItr;
             numAntsPerTrxLayerItr < MAX_ANTS_PER_LAYER; numAntsPerTrxLayerItr++)
        {
          ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc2, proto_rfapi_sdk, tvb, *plen, 0,
                                               "TrxDevices[%d]"
                                               " AntsPerTrxLayer[%d]", numTrxDevicesItr,
                                               numAntsPerTrxLayerItr);
          rfapi_sdk_msg_dsc3 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree3);
          ti2_len = *plen;

          if (packs == 0)
          {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 12;
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1))
            {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else
            {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, trxDeviceNum, tvb, *plen,
                              sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
          *plen += sizeof(trxDeviceNumTemp);
          packs -= sizeof(trxDeviceNumTemp);

          if (packs == 0)
          {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            proto_item_set_len(ti2, 3);
            remainingBytesToBoundary = 11;
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1))
            {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else
            {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          antElementTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, antElement, tvb, *plen,
                              sizeof(antElementTemp), antElementTemp);
          *plen += sizeof(antElementTemp);
          packs -= sizeof(antElementTemp);

          if (packs == 0 || packs == 1)
          {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 10;
            if (packs == 1)
            {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1))
            {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else
            {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          onOffTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, on_off, tvb, *plen,
                              sizeof(onOffTemp), onOffTemp);
          *plen += sizeof(onOffTemp);
          packs -= sizeof(onOffTemp);

          if (packs == 0 || packs == 1)
          {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 8;
            if (packs == 1)
            {
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1))
            {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else
            {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          rxPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, rxPhase, tvb, *plen,
                              sizeof(rxPhaseTemp), rxPhaseTemp);
          *plen += sizeof(rxPhaseTemp);
          packs -= sizeof(rxPhaseTemp);

          if (packs == 0 || packs == 1) {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 6;
            if (packs == 1)
            {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1))
            {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else
            {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          rxGainTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_int(rfapi_sdk_msg_dsc3, rxGain, tvb, *plen,
                             sizeof(rxGainTemp), rxGainTemp);
          *plen += sizeof(rxGainTemp);
          packs -= sizeof(rxGainTemp);

          if (packs == 0 || packs == 1)
          {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 4;
            if (packs == 1)
            {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1))
            {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else
            {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          txPhaseTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc3, txPhase, tvb, *plen,
                              sizeof(txPhaseTemp), txPhaseTemp);
          *plen += sizeof(txPhaseTemp);
          packs -= sizeof(txPhaseTemp);

          if (packs == 0 || packs == 1)
          {
            numAntModulesGlobalItr = numAntModulesItr;
            numBeamsGlobalItr = numBeamsItr;
            numTrxDeviceGlobalItr = numTrxDevicesItr;
            proto_item_set_len(ti2, (*plen - ti2_len));
            remainingBytesToBoundary = 2;
            if (packs == 1)
            {
              first_half_packet = tvb_get_guint8(tvb, *plen);
              remainingBytesToBoundary--;
            }
            if (numAntsPerTrxLayerItr == (MAX_ANTS_PER_LAYER-1))
            {
              numTrxDeviceGlobalItr++;
              numAntsPerTrxLayerGlobalItr = 0;
            }
            else
            {
              numAntsPerTrxLayerGlobalItr = numAntsPerTrxLayerItr+1;
            }
            return;
          }

          txGainTemp = sci_tvb_get_ntohs(tvb, *plen);
          proto_tree_add_int(rfapi_sdk_msg_dsc3, txGain, tvb, *plen,
                             sizeof(txGainTemp), txGainTemp);
          *plen += sizeof(txGainTemp);
          packs -= sizeof(txGainTemp);

          numAntsPerTrxLayerGlobalItr = 0;
          proto_item_set_len(ti2, (*plen - ti2_len));
        } // numAntsPerTrxLayerItr

        numTrxDeviceGlobalItr = 0;
        proto_item_set_len(ti1, (*plen - ti1_len));
      } // numTrxDevicesItr
      numAntsPerTrxLayerGlobalItr = MAX_ANTS_PER_LAYER;
      numTrxDeviceGlobalItr = MAX_TRX_DEVICES;

      proto_item_set_len(ti, (*plen - ti_len));
    } // numBeamsItr
    numBeamsGlobalItr = MAX_NUM_BEAMS;

  } // numAntModulesItr
}

static guint16
get_correct_pack_length_rssi()
{
  /*packet_size_till_ith_from_last is the sum of size of elements in RSSI ind
  starting from last element to ith element*/
  guint16 packet_size_till_ith_from_last[5] ={0,6,5,4,2};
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
  guint32  flagsTemp;
  guint8   numAntModulesTemp;
  guint8   antModuleIdTemp;
  guint32  statusTemp;
  guint16  rfSwStateTemp;
  guint16  wbrssiReqIdxTemp;
  guint8   scsTemp;
  guint16  sfnTemp;
  guint8   slotTemp;
  guint8   numRxPathsTemp;
  guint8   numSlotsTemp;
  guint8   numLayersItr;
  guint8   numSlotsItr;
  guint8   numSymbolsItr;
  guint8   dataValidTemp;
  guint16  rxPathIdTemp;
  guint16  symSfnTemp;
  guint8   symSlotTemp;
  guint8   symIdxTemp;
  guint8   lnaGainStateTemp;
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
  gint16 sizeOfDataPacket;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);


  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  sizeOfDataBeforeLoop = sizeof(antModuleIdTemp) + sizeof(statusTemp) + sizeof(wbrssiReqIdxTemp) +
                         sizeof(rfSwStateTemp) + sizeof(sfnTemp) + sizeof(slotTemp) + sizeof(scsTemp) +
                         sizeof(numRxPathsTemp) + sizeof(numSlotsTemp);
  sizeOfDataPacket = sizeof(dataValidTemp) + sizeof(rxPathIdTemp) +
                     sizeof(symSfnTemp) + sizeof(symSlotTemp) +
                     sizeof(symIdxTemp) + sizeof(symbRSSIdBFSTemp) +
                     sizeof(rxGaindBTemp) + sizeof(lnaGainStateTemp);

  if(segment == 0)
  {
    antModuleIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, antModId, tvb, *plen,
                        sizeof(antModuleIdTemp), antModuleIdTemp);
    *plen += sizeof(antModuleIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    wbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, reqIdx, tvb, *plen,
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

    numRxPathsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numRxPathsWbrssi, tvb, *plen,
                        sizeof(numRxPathsTemp), numRxPathsTemp);
    *plen += sizeof(numRxPathsTemp);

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
  packLen = sizeOfDataPacket;
  for(numLayersItr = numLayersItrWrssi; numLayersItr < numRxPathsTemp; numLayersItr++)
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
        packLen = sizeOfDataPacket;
        if(locationBrokenWbrssi != NO_PARAM)
        {
          packLen = get_correct_pack_length_rssi();
        }
        if( packs < sizeOfDataPacket)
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
           locationBrokenWbrssi == NO_PARAM))
        {
          packs -= sizeof(dataValidTemp);
          dataValidTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, dataValidWbrssi, tvb, *plen,
                              sizeof(dataValidTemp), dataValidTemp);
          *plen += sizeof(dataValidTemp);
          lastParamSuccessWbrssi = FIRST_PARAM;
          locationBrokenWbrssi = NO_PARAM;
        }
        if(packs < sizeof(rxPathIdTemp) && packs != 0)
        {
          locationBrokenWbrssi = SECOND_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxPathIdTemp) && (locationBrokenWbrssi == SECOND_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          if(ifHalfBrokenWbrssi)
          {
            packs -= sizeof(rxPathIdTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            rxPathIdTemp = 0;
            rxPathIdTemp = rxPathIdTemp | second_half_packet;
            rxPathIdTemp = (rxPathIdTemp << SECOND_HALF_PACKET_BITS)
                            | (firstHalfPacketWbrssi);
            a = (short)rxPathIdTemp;
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxPathIdWbrssi, tvb, *plen,
                                sizeof(rxPathIdTemp)/2, a);
            *plen += sizeof(rxPathIdTemp)/2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxPathIdTemp);
            rxPathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)rxPathIdTemp;
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, rxPathIdWbrssi, tvb, *plen,
                                sizeof(rxPathIdTemp), a);
            *plen += sizeof(rxPathIdTemp);
            lastParamSuccessWbrssi = SECOND_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
        }
        if(packs < sizeof(symSfnTemp) && packs != 0)
        {
          locationBrokenWbrssi = THIRD_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(symSfnTemp) && (locationBrokenWbrssi == THIRD_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          if(ifHalfBrokenWbrssi)
          {
            packs -= sizeof(symSfnTemp)/2;
            second_half_packet = tvb_get_guint8(tvb, *plen);
            symSfnTemp = 0;
            symSfnTemp = symSfnTemp | second_half_packet;
            symSfnTemp = (symSfnTemp << SECOND_HALF_PACKET_BITS)
                          | (firstHalfPacketWbrssi);
            a = (short)symSfnTemp;
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, symSfnWbrssi, tvb, *plen,
                                sizeof(symSfnTemp)/2, a);
            *plen += sizeof(symSfnTemp)/2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(symSfnTemp);
            symSfnTemp = sci_tvb_get_ntohs(tvb, *plen);
            a = (short)symSfnTemp;
            proto_tree_add_uint(rfapi_sdk_msg_dsc1, symSfnWbrssi, tvb, *plen,
                                sizeof(symSfnTemp), a);
            *plen += sizeof(symSfnTemp);
            lastParamSuccessWbrssi = THIRD_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
        }
        if(packs < sizeof(symSlotTemp) && packs != 0)
        {
          locationBrokenWbrssi = FOURTH_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(symSlotTemp) && (locationBrokenWbrssi == FOURTH_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          packs -= sizeof(symSlotTemp);
          symSlotTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, symSlotWbrssi, tvb, *plen,
                              sizeof(symSlotTemp), symSlotTemp);
          *plen += sizeof(symSlotTemp);
          lastParamSuccessWbrssi = FOURTH_PARAM;
          locationBrokenWbrssi = NO_PARAM;
        }
        if(packs < sizeof(symIdxTemp) && packs != 0)
        {
          locationBrokenWbrssi = FIFTH_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(symIdxTemp) && (locationBrokenWbrssi == FIFTH_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          packs -= sizeof(symIdxTemp);
          symIdxTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, symIdxWbrssi, tvb, *plen,
                              sizeof(symIdxTemp), symIdxTemp);
          *plen += sizeof(symIdxTemp);
          lastParamSuccessWbrssi = FIFTH_PARAM;
          locationBrokenWbrssi = NO_PARAM;
        }
        if(packs < sizeof(lnaGainStateTemp) && packs != 0)
        {
          locationBrokenWbrssi = SIXTH_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(lnaGainStateTemp) && (locationBrokenWbrssi == SIXTH_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          packs -= sizeof(lnaGainStateTemp);
          lnaGainStateTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapi_sdk_msg_dsc1, lnaGainStateWbrssi, tvb, *plen,
                              sizeof(lnaGainStateTemp), lnaGainStateTemp);
          *plen += sizeof(lnaGainStateTemp);
          lastParamSuccessWbrssi = SIXTH_PARAM;
          locationBrokenWbrssi = NO_PARAM;
        }
        if(packs < sizeof(symbRSSIdBFSTemp) && packs != 0)
        {
          locationBrokenWbrssi = SEVENTH_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(symbRSSIdBFSTemp) && (locationBrokenWbrssi == SEVENTH_PARAM ||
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
            lastParamSuccessWbrssi = SEVENTH_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
        }
        if(packs < sizeof(rxGaindBTemp) && packs != 0)
        {
          locationBrokenWbrssi = EIGHTH_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return ;
        }
        if(packs >= sizeof(rxGaindBTemp) && (locationBrokenWbrssi == EIGHTH_PARAM ||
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
            lastParamSuccessWbrssi = EIGHTH_PARAM;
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
dissect_rf_get_tx_power_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8  numAntModulesTemp;
  guint8  numAntModulesItr;
  guint8  antModuleIdTemp;
  guint32 statusTemp;
  guint16 rfSwStateTemp;
  guint16 txPowerReqIdxTemp;
  guint8  scsTemp;
  guint16 sfnTemp;
  guint8  slotTemp;
  guint8  numTxPathsTemp;
  guint8  numTxPathsItr;
  guint16 txPathIdTemp;
  gint16  txPowerDbmTemp;
  guint8  numTrxDevicesTemp;
  guint8  numTrxDevicesItr;
  guint8 trxDeviceNumTemp;
   
  guint16 ti_len;
  guint16 ti1_len;
  guint16 ti2_len;

  proto_item* tiAntModules;
  proto_item* tiTxPaths;
  proto_item* tiTrxDevices;

  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  proto_tree* rfapi_sdk_msg_dsc3 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for(numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    tiAntModules = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc,
                                                  proto_rfapi_sdk, tvb, *plen, 0,
                                                  "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(tiAntModules, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModuleIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModuleIdTemp), antModuleIdTemp);
    *plen += sizeof(antModuleIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    txPowerReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(txPowerReqIdxTemp), txPowerReqIdxTemp);
    *plen += sizeof(txPowerReqIdxTemp);

    sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, sfnTxPower, tvb, *plen,
                        sizeof(sfnTemp), sfnTemp);
    *plen += sizeof(sfnTemp);

    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, slotTxPower, tvb, *plen,
                        sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);

    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, scsTxPower, tvb, *plen,
                        sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);

    numTxPathsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numTxPathsTxPower, tvb, *plen,
                        sizeof(numTxPathsTemp), numTxPathsTemp);
    *plen += sizeof(numTxPathsTemp);

    numTrxDevicesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numTrxDevicesTxPower, tvb, *plen,
                        sizeof(numTrxDevicesTemp), numTrxDevicesTemp);
    *plen += sizeof(numTrxDevicesTemp);

    for(numTxPathsItr = 0; numTxPathsItr < numTxPathsTemp; numTxPathsItr++)
    {

      tiTxPaths = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                          tvb, *plen, 0, "TxPaths[%d]", numTxPathsItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(tiTxPaths, ett_rfapi_sdk_msg_data_subtree1);
      ti1_len = *plen;

      txPathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, txPathIdTxPower, tvb, *plen,
                          sizeof(txPathIdTemp), txPathIdTemp);
      *plen += sizeof(txPathIdTemp);
 
      txPowerDbmTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc2, txPowerDbmTxPower, tvb, *plen,
                         sizeof(txPowerDbmTemp), txPowerDbmTemp);
      *plen += sizeof(txPowerDbmTemp);

      for(numTrxDevicesItr = 0; numTrxDevicesItr < numTrxDevicesTemp; numTrxDevicesItr++)
      {
        tiTrxDevices = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc2, proto_rfapi_sdk,
                                                      tvb, *plen, 0,
                                                      "Device[%d]", numTrxDevicesItr);
        rfapi_sdk_msg_dsc3 = proto_item_add_subtree(tiTrxDevices, ett_rfapi_sdk_msg_data_subtree1);
        ti2_len = *plen;

        trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc3, trxDeviceNumTxPower, tvb, *plen,
                            sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
        *plen += sizeof(trxDeviceNumTemp);

        txPowerDbmTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_int(rfapi_sdk_msg_dsc3, txPowerDbmTxPower, tvb, *plen,
                           sizeof(txPowerDbmTemp), txPowerDbmTemp);
        *plen += sizeof(txPowerDbmTemp);

        proto_item_set_len(tiTrxDevices, (*plen - ti2_len));
      }
      proto_item_set_len(tiTxPaths, (*plen - ti1_len));
    }
    proto_item_set_len(tiAntModules, (*plen - ti_len));
  }
}

static void
dissect_rf_alarm_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8  numAntModulesTemp;
  guint8  antModuleIdTemp;
  guint16 rfSwStateTemp;
  guint8  numLayersTemp;
  guint8  numTrxDevicesTemp;
  guint32 moduleAlarmTemp;
  guint8  layerNumTemp;
  guint32 layerAlarmTemp;
  gint16  EIRPDbmTemp;
  gint16  rxGaindBTemp;
  guint8  trxDeviceNumTemp;
  guint32 deviceAlarmTemp;
  gint16  temperatureTemp;
  guint8  numAntModulesItr;
  guint8  numLayersItr;
  guint8  numTrxDevicesItr;
  guint16 packLen;
  guint16 ti_len;

  proto_item* tiLayer;
  proto_item* tiDevices;
  proto_item* tiAntModules;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;
  proto_tree* rfapi_sdk_msg_dsc3 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for(numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    tiAntModules = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc,
                                                  proto_rfapi_sdk, tvb, *plen, 0,
                                                  "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(tiAntModules, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModuleIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModuleIdTemp), antModuleIdTemp);
    *plen += sizeof(antModuleIdTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    numLayersTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numLayersAlarm, tvb, *plen,
                        sizeof(numLayersTemp), numLayersTemp);
    *plen += sizeof(numLayersTemp);

    numTrxDevicesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numTrxDevicesAlarm, tvb, *plen,
                        sizeof(numTrxDevicesTemp), numTrxDevicesTemp);
    *plen += sizeof(numTrxDevicesTemp);

    moduleAlarmTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, moduleMaskAlarm, tvb, *plen,
                        sizeof(moduleAlarmTemp), moduleAlarmTemp);
    *plen += sizeof(moduleAlarmTemp);

    packLen = sizeof(layerNumTemp) + sizeof(layerAlarmTemp) +
              sizeof(EIRPDbmTemp) + sizeof(rxGaindBTemp);

    for(numLayersItr = 0; numLayersItr < numLayersTemp; numLayersItr++)
    {
      tiLayer = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                               tvb, *plen, packLen,
                                               "Layer[%d]", numLayersItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(tiLayer,
                                                  ett_rfapi_sdk_msg_data_subtree2);

      layerNumTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, layerNumAlarm, tvb, *plen,
                          sizeof(layerNumTemp), layerNumTemp);
      *plen += sizeof(layerNumTemp);

      layerAlarmTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, layerMaskAlarm, tvb, *plen,
                          sizeof(layerAlarmTemp), layerAlarmTemp);
      *plen += sizeof(layerAlarmTemp);

      EIRPDbmTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc2, EIRPDbmAlarm, tvb, *plen,
                         sizeof(EIRPDbmTemp), EIRPDbmTemp);
      *plen += sizeof(EIRPDbmTemp);

      rxGaindBTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc2, rxGaindBAlarm, tvb, *plen,
                       sizeof(rxGaindBTemp), rxGaindBTemp);
      *plen += sizeof(rxGaindBTemp);
    }

    packLen = sizeof(trxDeviceNumTemp) + sizeof(deviceAlarmTemp) +
               sizeof(temperatureTemp);

    for(numTrxDevicesItr = 0; numTrxDevicesItr < numTrxDevicesTemp; numTrxDevicesItr++)
    {
      tiDevices = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                                 tvb, *plen, packLen,
                                                 "Device[%d]", numTrxDevicesItr);
      rfapi_sdk_msg_dsc3 = proto_item_add_subtree(tiDevices, ett_rfapi_sdk_msg_data_subtree3);

      trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc3, trxDeviceNumAlarm, tvb, *plen,
                          sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
      *plen += sizeof(trxDeviceNumTemp);

      deviceAlarmTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc3, deviceMaskAlarm, tvb, *plen,
                          sizeof(deviceAlarmTemp), deviceAlarmTemp);
      *plen += sizeof(deviceAlarmTemp);

      temperatureTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc3, tempAlarm, tvb, *plen,
                          sizeof(temperatureTemp), temperatureTemp);
      *plen += sizeof(temperatureTemp);
    }

    proto_item_set_len(tiAntModules, (*plen - ti_len));
  }
}

static void
dissect_rf_get_temperature_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32     flagsTemp;
  guint8      numAntModulesTemp;
  guint8      antModIdTemp;
  guint16     reqIdxTemp;
  guint8      numAntModulesItr;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, sizeof(antModIdTemp),
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);
  }
}

static void
dissect_rf_get_temperature_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint32 statusTemp;
  guint8  numAntModulesTemp;
  guint8  antModIdTemp;
  guint16 reqIdxTemp;
  guint8  numAntModulesItr;
  guint16 rfSwStateTemp;
  guint16 numTrxDevicesTemp;
  guint8  trxDeviceNumTemp;
  gint16  temperatureTemp;
  guint16 numTrxDevicesItr;
  guint16 packLen;
  guint16 ti_len;

  proto_item* tiDevices;
  proto_item* tiAntModules;

  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(statusTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                      sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    tiAntModules = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                                  tvb, *plen, 0,
                                                  "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(tiAntModules, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    numTrxDevicesTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, trxDeviceNumAlarm, tvb, *plen,
                        sizeof(numTrxDevicesTemp), numTrxDevicesTemp);
    *plen += sizeof(numTrxDevicesTemp);

    packLen = sizeof(trxDeviceNumTemp) + sizeof(temperatureTemp);

    for(numTrxDevicesItr = 0; numTrxDevicesItr < numTrxDevicesTemp; numTrxDevicesItr++)
    {
      tiDevices = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                                 tvb, *plen, packLen,
                                                 "Device[%d]", numTrxDevicesItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(tiDevices,ett_rfapi_sdk_msg_data_subtree2);

      trxDeviceNumTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, trxDeviceNumAlarm, tvb, *plen,
                          sizeof(trxDeviceNumTemp), trxDeviceNumTemp);
      *plen += sizeof(trxDeviceNumTemp);

      temperatureTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapi_sdk_msg_dsc1, tempAlarm, tvb, *plen,
                         sizeof(temperatureTemp), temperatureTemp);
      *plen += sizeof(temperatureTemp);
    }

    proto_item_set_len(tiAntModules, (*plen - ti_len));
  }
}

static void
dissect_rf_set_thresholds_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8  numAntModulesTemp;
  guint8  antModIdTemp;
  guint16 reqIdxTemp;
  guint8  numAntModulesItr;
  gint16  maxTxOperatingPower;
  gint16  txPowerLimit;
  gint16  maxPerformanceTemp;
  gint16  minPerformanceTemp;
  gint16  maxOperatingTemp;
  gint16  minOperatingTemp;
  guint16 ti_len;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                       "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    maxTxOperatingPower = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc, thresMaxTxOperatingPower, tvb, *plen,
                       sizeof(maxTxOperatingPower), maxTxOperatingPower);
    *plen += sizeof(maxTxOperatingPower);

    txPowerLimit = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc, thresTxPowerLimit, tvb, *plen,
                       sizeof(txPowerLimit), txPowerLimit);
    *plen += sizeof(txPowerLimit);

    maxPerformanceTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc, thresMaxPerformanceTemp, tvb, *plen,
                       sizeof(maxPerformanceTemp), maxPerformanceTemp);
    *plen += sizeof(maxPerformanceTemp);

    minPerformanceTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc, thresMinPerformanceTemp, tvb, *plen,
                       sizeof(minPerformanceTemp), minPerformanceTemp);
    *plen += sizeof(minPerformanceTemp);

    maxOperatingTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc, thresMaxOperatingTemp, tvb, *plen,
                       sizeof(maxOperatingTemp), maxOperatingTemp);
    *plen += sizeof(maxOperatingTemp);

    minOperatingTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc, thresMinOperatingTemp, tvb, *plen,
                       sizeof(minOperatingTemp), minOperatingTemp);
    *plen += sizeof(minOperatingTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_common_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statusTemp;
  guint32 statusTemp1;
  guint16 rfSwStatet;
  guint32 flagsht;
  guint8 numAntModulesht;
  guint8 num_AntModulesht;
  guint8 antModIdht;
  guint16 reqIdxTemp;
  guint16 ti_len;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsht = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsht), flagsht);
  *plen += sizeof(flagsht);
  statusTemp1 = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                      sizeof(statusTemp1), statusTemp1);
  *plen += sizeof(statusTemp1);

  numAntModulesht = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesht), numAntModulesht);
  *plen += sizeof(numAntModulesht);

  for (num_AntModulesht = 0; num_AntModulesht < numAntModulesht; num_AntModulesht++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", num_AntModulesht);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdht = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdht), antModIdht);
    *plen += sizeof(antModIdht);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStatet = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStatet), rfSwStatet);
    *plen += sizeof(rfSwStatet);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_enable_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statusTemp;
  guint16 bandTemp;
  guint16 rfSwStateTemp;
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  guint8 subbandTemp;
  guint16 ti_len;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                       sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    bandTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, band, tvb, *plen,
                        sizeof(bandTemp), bandTemp);
    *plen += sizeof(bandTemp);

    subbandTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, subband, tvb, *plen,
                        sizeof(subbandTemp), subbandTemp);
    *plen += sizeof(subbandTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_activate_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statusTemp;
  guint16 bandTemp;
  guint16 rfSwStateTemp;
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  guint8 subbandTemp;
  guint16 ti_len;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                        sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                        sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    bandTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, band, tvb, *plen,
                        sizeof(bandTemp), bandTemp);
    *plen += sizeof(bandTemp);

    subbandTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, subband, tvb, *plen,
                        sizeof(subbandTemp), subbandTemp);
    *plen += sizeof(subbandTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_get_cap_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint16 reqIdxTemp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen, sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, reqIdx, tvb, *plen,
                      sizeof(reqIdxTemp), reqIdxTemp);
  *plen += sizeof(reqIdxTemp);
}

static void
dissect_rf_stop_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                        sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, sizeof(antModIdTemp),
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);
  }
}

static void
dissect_rf_start_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

    for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
    {
      ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                          tvb, *plen, sizeof(numAntModulesTemp),
                                         "AntModuleId[%d]", numAntModulesItr);
      rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);

      antModIdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                          sizeof(antModIdTemp), antModIdTemp);
      *plen += sizeof(antModIdTemp);

      reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                          sizeof(reqIdxTemp), reqIdxTemp);
      *plen += sizeof(reqIdxTemp);
    }
}

static void
dissect_rf_activate_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8 execNowTemp;
  guint8 slotTemp;
  guint8 scsTemp;
  guint16 frameTemp;
  guint32  execTimeTemp;
  proto_item* ti1;
  proto_item* ti;
  guint16 systemframeTemp;
  guint8 subframeTemp;
  guint32 flagsTemp;
  guint8 numAntModulesTemp;
  guint8 numAntModulesItr;
  guint8 antModIdTemp;
  guint16 reqIdxTemp;
  guint16 ti_len;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    execNowTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, execnow, tvb, *plen, sizeof(execNowTemp), execNowTemp);
    *plen += sizeof(execNowTemp);

    execTimeTemp = sci_tvb_get_ntohl(tvb, *plen);
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                         tvb, *plen, sizeof(execTimeTemp),
                                         "execTime: %d",execTimeTemp);
    rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);

    frameTemp = sci_tvb_get_ntohs(tvb, *plen);
    systemframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SYSTEM_FRAME,START_BIT_FOR_SYSTEM_FRAME);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, systemframe, tvb, *plen,
                        sizeof(systemframeTemp), systemframeTemp);

    subframeTemp = bitExtracted(frameTemp,NUM_BITS_FOR_SUBFRAME,START_BIT_FOR_SUBFRAME);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, subframe, tvb, *plen,
                        sizeof(subframeTemp), subframeTemp);
    *plen += sizeof(frameTemp);

    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, slot1, tvb, *plen,
                        sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);

    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc2, scs, tvb, *plen,
                        sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_set_thresholds_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint32 statusTemp;
  guint8  numAntModulesTemp;
  guint8  antModIdTemp;
  guint16 rfSwStateTemp;
  guint16 reqIdxTemp;
  guint8  numAntModulesItr;
  gint16  maxTxOperatingPower;
  gint16  txPowerLimit;
  gint16  maxPerformanceTemp;
  gint16  minPerformanceTemp;
  gint16  maxOperatingTemp;
  gint16  minOperatingTemp;
  guint16 ti_len;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(statusTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen,
                      sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    *plen += sizeof(statusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    maxTxOperatingPower = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, thresMaxTxOperatingPower, tvb, *plen,
                       sizeof(maxTxOperatingPower), maxTxOperatingPower);
    *plen += sizeof(maxTxOperatingPower);

    txPowerLimit = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, thresTxPowerLimit, tvb, *plen,
                       sizeof(txPowerLimit), txPowerLimit);
    *plen += sizeof(txPowerLimit);

    maxPerformanceTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, thresMaxPerformanceTemp, tvb, *plen,
                       sizeof(maxPerformanceTemp), maxPerformanceTemp);
    *plen += sizeof(maxPerformanceTemp);

    minPerformanceTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, thresMinPerformanceTemp, tvb, *plen,
                       sizeof(minPerformanceTemp), minPerformanceTemp);
    *plen += sizeof(minPerformanceTemp);

    maxOperatingTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, thresMaxOperatingTemp, tvb, *plen,
                       sizeof(maxOperatingTemp), maxOperatingTemp);
    *plen += sizeof(maxOperatingTemp);

    minOperatingTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_int(rfapi_sdk_msg_dsc1, thresMinOperatingTemp, tvb, *plen,
                       sizeof(minOperatingTemp), minOperatingTemp);
    *plen += sizeof(minOperatingTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_get_nbrssi_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 flagsTemp;
  guint8  numAntModulesTemp;
  guint8  antModIdTemp;
  guint8  numAntModulesItr;
  guint16 nbrssiReqIdxTemp;
  guint16 sfnTemp;
  guint8  slotTemp;
  guint8  scsTemp;
  guint8  numSlotsTemp;
  guint16 numCarriersTemp;
  guint8  numCarriersItr;
  guint16 carrierIdTemp;
  guint16 ti_len;

  proto_item* tiAntModules;
  proto_item* tiCarriers;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    tiAntModules = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                                  tvb, *plen, sizeof(antModIdTemp),
                                                  "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(tiAntModules, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    nbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                       sizeof(nbrssiReqIdxTemp), nbrssiReqIdxTemp);
    *plen += sizeof(nbrssiReqIdxTemp);

    sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, sfnNbrssi, tvb, *plen,
                       sizeof(sfnTemp), sfnTemp);
    *plen += sizeof(sfnTemp);

    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, slotWbrssi, tvb, *plen,
                       sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);

    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, scsWbrssi, tvb, *plen,
                        sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);

    numSlotsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numSlotsWbrssi, tvb, *plen,
                        sizeof(numSlotsTemp), numSlotsTemp);
    *plen += sizeof(numSlotsTemp);

    numCarriersTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, numCarriers, tvb, *plen,
                        sizeof(numCarriersTemp), numCarriersTemp);
    *plen += sizeof(numCarriersTemp);

    for (numCarriersItr = 0; numCarriersItr < numCarriersTemp; numCarriersItr++)
    {
      tiCarriers = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk,
                                                  tvb, *plen, sizeof(carrierIdTemp),
                                                  "CarriersId[%d]", numCarriersItr);
      rfapi_sdk_msg_dsc2 = proto_item_add_subtree(tiCarriers, ett_rfapi_sdk_msg_data_subtree2);

      carrierIdTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc2, carrierIdNbrssi, tvb, *plen,
                          sizeof(carrierIdTemp), carrierIdTemp);
      *plen += sizeof(carrierIdTemp);
    }

    proto_item_set_len(tiAntModules, (*plen - ti_len));
  }
}

static void
dissect_rf_get_nbrssi_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  flagsTemp;
  guint8   numAntModulesTemp;
  guint8   antModIdTemp;
  guint32  statusTemp;
  guint16  rfSwStateTemp;
  guint16  nbrssiReqIdxTemp;
  guint8   scsTemp;
  guint16  sfnTemp;
  guint8   slotTemp;
  guint16  numCarriersTemp;
  guint8   numRxPathsTemp;
  guint8   numSlotsTemp;
  guint8   numAntModulesItr;
  guint16  numCarriersItr;
  guint8   numRxPathsItr;
  guint8   numSlotsItr;
  guint8   numSymbolsItr;
  guint8   dataValidTemp;
  guint16  carrierIdTemp;
  guint16  rxPathIdTemp;
  guint16  symbSfnTemp;
  guint8   symbSlotTemp;
  guint8   symbIdxTemp;
  gint16   symbRssidBFSTemp;

  guint16  ti_len, ti1_len;
  guint16  packs = vend_spec_len;

  proto_item* ti;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;
  proto_tree* rfapi_sdk_msg_dsc2 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  if (segment == 0)
  {
    flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                        sizeof(flagsTemp), flagsTemp);
    *plen += sizeof(flagsTemp);

    numAntModulesTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                        sizeof(numAntModulesTemp), numAntModulesTemp);
    *plen += sizeof(numAntModulesTemp);

    packs = packs - SIZE_OF_COMMON_MSG_HEADER - sizeof(flagsTemp) - sizeof(numAntModulesTemp);

    numAntModulesGlobalItr = 0;
    numAntModulesGlobal = numAntModulesTemp;
    numCarriersGlobalItr = MAX_NUM_CARRIERS_PER_MODULE;
    numCarriersGlobal = 0;
    numRxPathsGlobalItr = MAX_NUM_LAYERS;
    numRxPathsGlobal = 0;
    numSlotsGlobalItr = MAX_NUM_SLOTS_RSSI_REQ;
    numSlotsGlobal = 0;
    numSymbolsGlobalItr = NUM_SYMBOLS_PER_SLOT;
  }
  else
  {
    packs = packs - SIZE_OF_COMMON_MSG_HEADER - remainingBytesToBoundary;
    *plen += remainingBytesToBoundary;
  }

  for (numAntModulesItr = numAntModulesGlobalItr; numAntModulesItr < numAntModulesGlobal;
                                                  numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                        "AntModules[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    if (numCarriersGlobalItr == MAX_NUM_CARRIERS_PER_MODULE) {
        if (packs == 0)
        {
          numAntModulesGlobal = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 17;
          return;
        }

        antModIdTemp = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                            sizeof(antModIdTemp), antModIdTemp);
        *plen += sizeof(antModIdTemp);
        packs -= sizeof(antModIdTemp);

        if (packs < 4)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 16;
          if (packs != 0)
          {
            remainingBytesToBoundary -= packs;
          }
          return;
        }

        statusTemp = sci_tvb_get_ntohl(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, status2, tvb, *plen,
                            sizeof(statusTemp), statusTemp);
        *plen += sizeof(statusTemp);
        packs -= sizeof(statusTemp);

        if (packs == 0 || packs == 1)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 12;
          if (packs != 0) {
            remainingBytesToBoundary -= packs;
          }
          return;
        }

        rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                            sizeof(rfSwStateTemp), rfSwStateTemp);
        *plen += sizeof(rfSwStateTemp);
        packs -= sizeof(rfSwStateTemp);

        if (packs == 0 || packs == 1)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 10;
          if (packs != 0) {
            remainingBytesToBoundary -= packs;
          }
          return;
        }

        nbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                            sizeof(nbrssiReqIdxTemp), nbrssiReqIdxTemp);
        *plen += sizeof(nbrssiReqIdxTemp);
        packs -= sizeof(nbrssiReqIdxTemp);

        if (packs == 0 || packs == 1)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 8;
          if (packs != 0) {
            remainingBytesToBoundary -= packs;
          }
          return;
        }

        sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, sfnNbrssi, tvb, *plen,
                            sizeof(sfnTemp), sfnTemp);
        *plen += sizeof(sfnTemp);
        packs -= sizeof(sfnTemp);

        if (packs == 0)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 6;
          return;
        }

        slotTemp = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, slotNbrssi, tvb, *plen,
                            sizeof(slotTemp), slotTemp);
        *plen += sizeof(slotTemp);
        packs -= sizeof(slotTemp);

        if (packs == 0)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 5;
          return;
        }

        scsTemp = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, scsNbrssi, tvb, *plen,
                            sizeof(scsTemp), scsTemp);
        *plen += sizeof(scsTemp);
        packs -= sizeof(scsTemp);

        if (packs == 0 || packs == 1)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 4;
          if (packs != 0) {
            remainingBytesToBoundary -= packs;
          }
          return;
        }

        numCarriersTemp = sci_tvb_get_ntohs(tvb, *plen);
        numCarriersGlobal = numCarriersTemp;
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, numCarriersNbrssi, tvb, *plen,
                            sizeof(numCarriersTemp), numCarriersTemp);
        *plen += sizeof(numCarriersTemp);
        packs -= sizeof(numCarriersTemp);

        if (packs == 0)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 2;
          return;
        }

        numRxPathsTemp = tvb_get_guint8(tvb, *plen);
        numRxPathsGlobal = numRxPathsTemp;
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, numRxPathsNbrssi, tvb, *plen,
                            sizeof(numRxPathsTemp), numRxPathsTemp);
        *plen += sizeof(numRxPathsTemp);
        packs -= sizeof(numRxPathsTemp);

        if (packs == 0)
        {
          numAntModulesGlobalItr = numAntModulesItr;
          proto_item_set_len(ti, (*plen - ti_len));
          remainingBytesToBoundary = 1;
          return;
        }

        numSlotsTemp = tvb_get_guint8(tvb, *plen);
        numSlotsGlobal = numSlotsTemp;
        proto_tree_add_uint(rfapi_sdk_msg_dsc1, numSlotsNbrssi, tvb, *plen,
                            sizeof(numSlotsTemp), numSlotsTemp);
        *plen += sizeof(numSlotsTemp);
        packs -= sizeof(numSlotsTemp);

        numCarriersGlobalItr = 0;
        numRxPathsGlobalItr = 0;
        numSlotsGlobalItr = 0;
        numSymbolsGlobalItr = 0;
    }

    for (numCarriersItr = numCarriersGlobalItr; numCarriersItr < numCarriersGlobal;
                                                numCarriersItr++)
    {
      for (numRxPathsItr = numRxPathsGlobalItr; numRxPathsItr < numRxPathsGlobal;
                                                numRxPathsItr++)
      {
        for (numSlotsItr = numSlotsGlobalItr; numSlotsItr < numSlotsGlobal;
                                              numSlotsItr++, numSlotsGlobalItr)
        {
           for (numSymbolsItr = numSymbolsGlobalItr; numSymbolsItr < NUM_SYMBOLS_PER_SLOT;
                                                     numSymbolsItr++)
           {
              ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc1, proto_rfapi_sdk, tvb, *plen,
                                                   0, "Carrier[%d]Path[%d]Slot[%d]Symbol[%d]",
                                                   numCarriersItr, numRxPathsItr, numSlotsItr,
                                                   numSymbolsItr);
              rfapi_sdk_msg_dsc2 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
              ti1_len = *plen;

              numAntModulesGlobalItr = numAntModulesItr;
              numCarriersGlobalItr = numCarriersItr;
              numRxPathsGlobalItr = numRxPathsItr;
              numSlotsGlobalItr = numSlotsItr;
              numSymbolsGlobalItr = numSymbolsItr;

              if (packs == 0)
              {
                numSymbolsGlobalItr++;
                remainingBytesToBoundary = 11;
                return;
              }

              dataValidTemp = tvb_get_guint8(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, dataValidNbrssi, tvb, *plen,
                                  sizeof(dataValidTemp), dataValidTemp);
              *plen += sizeof(dataValidTemp);
              packs -= sizeof(dataValidTemp);

              if (packs == 0 || packs == 1)
              {
                  numSymbolsGlobalItr++;
                  remainingBytesToBoundary = 10;
                  if (packs == 1) {
                    remainingBytesToBoundary--;
                  }
                  return;
              }

              carrierIdTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, carrierIdNbrssi, tvb, *plen,
                                  sizeof(carrierIdTemp), carrierIdTemp);
              *plen += sizeof(carrierIdTemp);
              packs -= sizeof(carrierIdTemp);

              if (packs == 0 || packs == 1)
              {
                  numSymbolsGlobalItr++;
                  if (packs == 1) {
                    remainingBytesToBoundary--;
                  }
                  return;
              }

              rxPathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, rxPathIdNbrssi, tvb, *plen,
                                  sizeof(rxPathIdTemp), rxPathIdTemp);
              *plen += sizeof(rxPathIdTemp);
              packs -= sizeof(rxPathIdTemp);

              if (packs == 0 || packs == 1)
              {
                  numSymbolsGlobalItr++;
                  remainingBytesToBoundary = 6;
                  if (packs == 1) {
                    remainingBytesToBoundary--;
                  }
                  return;
              }

              symbSfnTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, sfnNbrssi, tvb, *plen,
                                  sizeof(symbSfnTemp), symbSfnTemp);
              *plen += sizeof(symbSfnTemp);
              packs -= sizeof(symbSfnTemp);

              if (packs == 0)
              {
                  numSymbolsGlobalItr++;
                  remainingBytesToBoundary = 4;
                  return;
              }

              symbSlotTemp = tvb_get_guint8(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, slotNbrssi, tvb, *plen,
                                  sizeof(symbSlotTemp), symbSlotTemp);
              *plen += sizeof(symbSlotTemp);
              packs -= sizeof(symbSlotTemp);

              if (packs == 0)
              {
                  numSymbolsGlobalItr++;
                  remainingBytesToBoundary = 3;
                  return;
              }

              symbIdxTemp = tvb_get_guint8(tvb, *plen);
              proto_tree_add_uint(rfapi_sdk_msg_dsc2, symbIdxNbrssi, tvb, *plen,
                                  sizeof(symbIdxTemp), symbIdxTemp);
              *plen += sizeof(symbIdxTemp);
              packs -= sizeof(symbIdxTemp);

              if (packs == 0 || packs == 1)
              {
                  numSymbolsGlobalItr++;
                  remainingBytesToBoundary = 2;
                  if (packs == 1) {
                    remainingBytesToBoundary--;
                  }
                  return;
              }

              symbRssidBFSTemp = sci_tvb_get_ntohs(tvb, *plen);
              proto_tree_add_int(rfapi_sdk_msg_dsc2, symbRssidBFSNbrssi, tvb, *plen,
                                  sizeof(symbRssidBFSTemp), symbRssidBFSTemp);
              *plen += sizeof(symbRssidBFSTemp);
              packs -= sizeof(symbRssidBFSTemp);

              proto_item_set_len(ti1, (*plen - ti1_len));
           } // numSymbolsItr
           numSymbolsGlobalItr = 0;

           proto_item_set_len(ti1, (*plen - ti1_len));
        } // numSlotsItr
        numSymbolsGlobalItr = 0;
        numSlotsGlobalItr = 0;

        proto_item_set_len(ti1, (*plen - ti1_len));
      } // numRxPathsItr
      numSymbolsGlobalItr = 0;
      numSlotsGlobalItr = 0;
      numRxPathsGlobalItr = 0;

      proto_item_set_len(ti1, (*plen - ti1_len));
    } // numCarrierssItr
    numSymbolsGlobalItr = 0;
    numSlotsGlobalItr = 0;
    numRxPathsGlobalItr = 0;
    numCarriersGlobalItr = 0;

  } // numAntModulesItr
}

static void
dissect_rf_test_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32     flagsTemp;
  guint16     testTypeTemp;
  guint8      numAntModulesTemp;
  guint8      antModIdTemp;
  guint16     reqIdxTemp;
  guint8      numAntModulesItr;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                       sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  testTypeTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, testType, tvb, *plen,
                      sizeof(testTypeTemp), testTypeTemp);
  *plen += sizeof(testTypeTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, sizeof(antModIdTemp),
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);
  }
}

static void
dissect_rf_test_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32     flagsTemp;
  guint16     testIdxTemp;
  guint16     testTypeTemp;
  guint8      numAntModulesTemp;
  guint8      antModIdTemp;
  guint16     reqIdxTemp;
  guint8      numAntModulesItr;
  guint32     testStatusTemp;
  guint16     rfSwStateTemp;
  guint16     ti_len;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  testIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, testIdx, tvb, *plen,
                      sizeof(testIdxTemp), testIdxTemp);
  *plen += sizeof(testIdxTemp);

  testTypeTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, testType, tvb, *plen,
                      sizeof(testTypeTemp), testTypeTemp);
  *plen += sizeof(testTypeTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, 0,
                                       "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    ti_len = *plen;

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    testStatusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, testStatus, tvb, *plen,
                        sizeof(testStatusTemp), testStatusTemp);
    *plen += sizeof(testStatusTemp);

    rfSwStateTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, rfSwState, tvb, *plen,
                        sizeof(rfSwStateTemp), rfSwStateTemp);
    *plen += sizeof(rfSwStateTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);

    proto_item_set_len(ti, (*plen - ti_len));
  }
}

static void
dissect_rf_get_sw_state_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32     flagsTemp;
  guint8      numAntModulesTemp;
  guint8      antModIdTemp;
  guint16     reqIdxTemp;
  guint8      numAntModulesItr;

  proto_item* ti;
  proto_tree* rfapi_sdk_msg_dsc  = NULL;
  proto_tree* rfapi_sdk_msg_dsc1 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  flagsTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, flags, tvb, *plen,
                      sizeof(flagsTemp), flagsTemp);
  *plen += sizeof(flagsTemp);

  numAntModulesTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, numAntModules, tvb, *plen,
                      sizeof(numAntModulesTemp), numAntModulesTemp);
  *plen += sizeof(numAntModulesTemp);

  for (numAntModulesItr = 0; numAntModulesItr < numAntModulesTemp; numAntModulesItr++)
  {
    ti = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk,
                                        tvb, *plen, sizeof(antModIdTemp),
                                        "AntModuleId[%d]", numAntModulesItr);
    rfapi_sdk_msg_dsc1 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);

    antModIdTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, antModId, tvb, *plen,
                        sizeof(antModIdTemp), antModIdTemp);
    *plen += sizeof(antModIdTemp);

    reqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc1, reqIdx, tvb, *plen,
                        sizeof(reqIdxTemp), reqIdxTemp);
    *plen += sizeof(reqIdxTemp);
  }
}

static void
dissect_rfapi_msg_data(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, int msg_type, guint32* plen)
{
  proto_item* ti;
  ti = proto_tree_add_protocol_format(tree, proto_rfapi_sdk, tvb, *plen, -1,
                                      "Message Data (%s)",
                                      val_to_str(msg_type, rfapi_msg_header_string, "Unknown"));
  col_add_str(pinfo->cinfo, COL_INFO, val_to_str(msg_type, rfapi_msg_header_string, "Unknown"));
  switch (msg_type)
  {
    case RF_SET_BEAM_TABLE_REQ_V1:
      dissect_rf_set_beam_table_v1_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_BEAM_TABLE_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_SLOT_CONFIG_REQ_V1:
      dissect_rf_set_slot_config_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_SLOT_CONFIG_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_LOAD_BEAM_REQ_V1:
      dissect_rf_load_beam_table_v1_req(tvb, pinfo, ti, plen);
      break;
    case RF_LOAD_BEAM_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_ENABLE_REQ_V1:
      dissect_rf_enable_req(tvb, pinfo, ti, plen);
      break;
    case RF_DISABLE_REQ_V1:
      dissect_rf_disable_req(tvb, pinfo, ti, plen);
      break;
    case RF_DISABLE_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_TX_POWER_REQ_V1:
      dissect_rf_set_tx_power_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_TX_POWER_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_REQ_V1:
      dissect_rf_config_req(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_HW_CONFIG_REQ_V1:
      dissect_rf_hw_config_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_HW_CONFIG_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_STOP_REQ_V1:
      dissect_rf_stop_req(tvb, pinfo, ti, plen);
      break;
    case RF_STOP_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_START_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_ENABLE_RSP_V1:
      dissect_rf_enable_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_BEAM_TABLE_REQ_V1:
      dissect_rf_get_beam_table_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_BEAM_TABLE_RSP_V1:
      dissect_rf_get_beam_table_v1_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_CAPABILITIES_RSP_V1:
      dissect_rf_get_capabilities_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_RXAGC_CONTROL_REQ_V1:
      dissect_rf_rxagc_ctrl_req(tvb, pinfo, ti, plen);
      break;
    case RF_RXAGC_CONTROL_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_WBRSSI_REQ_V1:
      dissect_rf_get_wbrssi_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_WBRSSI_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_WBRSSI_IND_V1:
      dissect_rf_get_wbrssi_ind(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TSSI_REQ_V1:
      dissect_rf_get_tssi_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TSSI_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TSSI_IND_V1:
      dissect_rf_get_tssi_ind(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TX_POWER_REQ_V1:
      dissect_rf_get_tx_power_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TX_POWER_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TX_POWER_IND_V1:
      dissect_rf_get_tx_power_ind(tvb, pinfo, ti, plen);
      break;
    case RF_ALARMS_IND_V1:
      dissect_rf_alarm_ind(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TEMPERATURE_REQ_V1:
      dissect_rf_get_temperature_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TEMPERATURE_RSP_V1:
      dissect_rf_get_temperature_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_THRESHOLDS_REQ_V1:
      dissect_rf_set_thresholds_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_THRESHOLDS_RSP_V1:
      dissect_rf_set_thresholds_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_ACTIVATE_REQ_V0:
      dissect_rf_activate_req(tvb, pinfo, ti, plen);
      break;
    case RF_ACTIVATE_RSP_V0:
      dissect_rf_activate_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_START_REQ_V1:
      dissect_rf_start_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_CAPABILITIES_REQ_V1:
      dissect_rf_get_cap_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_NBRSSI_REQ_V0:
      dissect_rf_get_nbrssi_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_NBRSSI_RSP_V0:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_NBRSSI_IND_V0:
      dissect_rf_get_nbrssi_ind(tvb, pinfo, ti, plen);
      break;
    case RF_TEST_REQ_V1:
      dissect_rf_test_req(tvb, pinfo, ti, plen);
      break;
    case RF_TEST_RSP_V1:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_TEST_IND_V1:
      dissect_rf_test_ind(tvb, pinfo, ti, plen);
      break;
    case RF_GET_SW_STATE_REQ_V0:
      dissect_rf_get_sw_state_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_SW_STATE_RSP_V0:
      dissect_rf_common_rsp(tvb, pinfo, ti, plen);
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
  dissect_rfapi_msg_data(tvb, pinfo, tree, msg_header_type, &len);
}
