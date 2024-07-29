/* packetrfapi.c
* Copyright (c) 2019-2020 The Linux Foundation. All rights reserved.
+ ​​​​Copyright (c) 2023-2024 Qualcomm Innovation Center, Inc. All rights reserved.​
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
guint8   numPathsItrWrssi = 0;
guint8   numSlotsItrWbrssi = 0;
guint8   numSymbolsItrWbrssi = 0;
guint8   locationBrokenWbrssi = 0;
guint8   ifHalfBrokenWbrssi = 0;
guint8   lastParamSuccessWbrssi = 0;
guint8   firstHalfPacketWbrssi;
guint8   numSlotsWbrssiG;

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
    { &pathId3,
    { "pathId", "rfapi_sdk.msg_pathid3.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathId4,
    { "pathId", "rfapi_sdk.msg_pathid4.len_body",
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
    { &rxPathBitmask,
    { "rxPathBitmask", "rfapi_sdk.msg_rxPathBitmask.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPathBitmask,
    { "txPathBitmask", "rfapi_sdk.msg_txPathBitmask.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &bandwidth1,
    { "bandwidth", "rfapi_sdk.msg_bandwidth1.len_body",
    FT_UINT32, BASE_DEC, VALS(rfapi_bandwidth_string), 0x0,
    NULL, HFILL } },
    { &frequency1,
    { "frequency", "rfapi_sdk.msg_frequency1.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &frequencyRx,
    { "frequencyRx", "rfapi_sdk.msg_frequencyRx.len_body",
    FT_UINT32, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &frequencyTx,
    { "frequencyTx", "rfapi_sdk.msg_frequencyTx.len_body",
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
    { &enableRxagc,
    { "enable", "rfapi_sdk.msg_enableRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &antBitmaskRxagc,
    { "antBitmask", "rfapi_sdk.msg_antBitmaskRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &initialGainStateRxagc,
    { "initialGainState", "rfapi_sdk.msg_initialGainStateRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &criticalThresholdRxagc,
    { "criticalThreshold", "rfapi_sdk.msg_criticalThresholdRxagc.len_body",
    FT_INT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &upThresholdRxagc,
    { "upThresholdRxagc", "rfapi_sdk.msg_upThresholdRxagc.len_body",
    FT_INT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &downThresholdRxagc,
    { "downThresholdRxagc", "rfapi_sdk.msg_downThresholdRxagc.len_body",
    FT_INT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numberOfSlotsRxagc,
    { "numberOfSlotsRxagc", "rfapi_sdk.msg_numberOfSlotsRxagc.len_body",
    FT_UINT16, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &nominalStepRxagc,
    { "nominalStepRxagc", "rfapi_sdk.msg_nominalStepRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &criticalStepRxagc,
    { "criticalStepRxagc", "rfapi_sdk.msg_criticalStepRxagc.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &delayUsecRxagc,
    { "delayUsecRxagc", "rfapi_sdk.msg_delayUsecRxagc.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rssiIntegRxagc,
    { "rssiIntegRxagc", "rfapi_sdk.msg_rssiIntegRxagc.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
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
    { &maxComponentCarriersCapabilities,
    { "maxComponentCarriersCapabilities",
      "rfapi_sdk.msg_maxComponentCarriersCapabilities.len_body",
    FT_UINT8, BASE_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numBandsCapabilities,
    { "numBandsCapabilities", "rfapi_sdk.msg_numBandsCapabilities.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &bandCapabilities,
    { "bandCapabilities", "rfapi_sdk.msg_bandCapabilities.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numBandwidthsCapabilities,
    { "numBandwidthsCapabilities",
      "rfapi_sdk.msg_numBandwidthsCapabilities.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &bandwidthsSupportedCapabilities,
    { "bandwidthsSupportedCapabilities",
      "rfapi_sdk.msg_bandwidthsSupportedCapabilities.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &aclrViolationThresholdSet,
    { "aclrViolationThresholdSet", "rfapi_sdk.msg_aclrViolationThresholdSet.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &aclrViolationThreshold,
    { "aclrViolationThreshold", "rfapi_sdk.msg_aclrViolationThreshold.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxAclrIterSet,
    { "maxAclrIterSet", "rfapi_sdk.msg_maxAclrIterSet.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxAclrIter,
    { "maxAclrIter", "rfapi_sdk.msg_maxAclrIter.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxIterPerAclrSet,
    { "maxIterPerAclrSet", "rfapi_sdk.msg_maxIterPerAclrSet.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxIterPerAclr,
    { "maxIterPerAclr", "rfapi_sdk.msg_maxIterPerAclr.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &settlingTimeInSecSet,
    { "settlingTimeInSecSet", "rfapi_sdk.msg_settlingTimeInSecSet.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &settlingTimeInSec,
    { "settlingTimeInSec", "rfapi_sdk.msg_settlingTimeInSec.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &psampSet,
    { "psampSet", "rfapi_sdk.msg_psampSet.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &centerBandNum,
    { "centerBandNum", "rfapi_sdk.msg_centerBandNum.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &adjacentBandNum,
    { "adjacentBandNum", "rfapi_sdk.msg_adjacentBandNum.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numOfSegmentsACLR,
    { "numOfSegmentsACLR", "rfapi_sdk.msg_numOfSegmentsACLR.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &transitionBandNum,
    { "transitionBandNum", "rfapi_sdk.msg_transitionBandNum.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txReqIdxTxPower,
    { "txReqIdxTxPower", "rfapi_sdk.msg_txReqIdxTxPower.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &scsTxPower,
    { "scsTxPower", "rfapi_sdk.msg_scsTxPower.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPathIdTxPower,
    { "txPathIdTxPower", "rfapi_sdk.msg_txPathIdTxPower.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sfnTxPower,
    { "sfnTxPower", "rfapi_sdk.msg_sfnTxPower.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slotTxPower,
    { "slotTxPower", "rfapi_sdk.msg_slotTxPower.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &startSymbolTxPower,
    { "startSymbolTxPower", "rfapi_sdk.msg_startSymbolTxPower.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numSymbolsTxPower,
    { "numSymbolsTxPower", "rfapi_sdk.msg_numSymbolsTxPower.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rlReqIdx,
    { "rlReqIdx", "rfapi_sdk.msg_rlReqIdx.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPathIdGetRl,
    { "txPathIdGetRl", "rfapi_sdk.msg_txPathIdGetRl.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &vswrFwdRSSIRl,
    { "vswrFwdRSSIRl", "rfapi_sdk.msg_vswrFwdRSSIRl.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &vswrRevRSSIRl,
    { "vswrRevRSSIRl", "rfapi_sdk.msg_vswrRevRSSIRl.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sfnGetRl,
    { "sfnGetRl", "rfapi_sdk.msg_sfnGetRl.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &slotGetRl,
    { "slotGetRl", "rfapi_sdk.msg_slotGetRl.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &tSSIdBFS10TxPower,
    { "tSSIdBFS10TxPower", "rfapi_sdk.msg_tSSIdBFS10TxPower.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPowerdBm10TxPower,
    { "txPowerdBm10TxPower", "rfapi_sdk.msg_txPowerdBm10TxPower.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &nvStaticVersionRfswInfo,
    { "nvStaticVersionRfswInfo_static", "rfapi_sdk.msg_nvStaticVersionRfswInfo.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &nvAlgoCalStaticVersionRfswInfo,
    { "nvAlgoCalStaticVersionRfswInfo_static",
    "rfapi_sdk.msg_nvAlgoCalStaticVersionRfswInfo.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &dpdNvKernelVersionRfswInfo,
    { "dpdNvKernelVersionRfswInfo_static", "rfapi_sdk.msg_dpdNvKernelVersionRfswInfo.len_body",
    FT_UINT64, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &dpdNvNonKernelVersionRfswInfo,
    { "dpdNvNonKernelVersionRfswInfo_static",
    "rfapi_sdk.msg_dpdNvNonKernelVersionRfswInfo.len_body",
    FT_UINT64, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &majorVersionRfswInfo,
    { "majorVersionRfswInfo_cal", "rfapi_sdk.msg_majorVersionRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minorVersionRfswInfo,
    { "minorVersionRfswInfo_cal", "rfapi_sdk.msg_minorVersionRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &buildNumberRfswInfo,
    { "buildNumberRfswInfo_cal", "rfapi_sdk.msg_buildNumberRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &revisionRfswInfo,
    { "revisionRfswInfo_cal", "rfapi_sdk.msg_revisionRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &reservedRfswInfo,
    { "reservedRfswInfo_cal", "rfapi_sdk.msg_reservedRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rfswMajorVerRfswInfo,
    { "rfswMajorVerRfswInfo_cal", "rfapi_sdk.msg_rfswMajorVerRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rfswMinorVerRfswInfo,
    { "rfswMinorVerRfswInfo_cal", "rfapi_sdk.msg_rfswMinorVerRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rfswPatchVerRfswInfo,
    { "rfswPatchVerRfswInfo_cal", "rfapi_sdk.msg_rfswPatchVerRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &jsonMajorVerRfswInfo,
    { "jsonMajorVerRfswInfo_cal", "rfapi_sdk.msg_jsonMajorVerRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &jsonMinorVerRfswInfo,
    { "jsonMinorVerRfswInfo_cal", "rfapi_sdk.msg_jsonMinorVerRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &chipVersionRfswInfo,
    { "chipVersionRfswInfo_cal", "rfapi_sdk.msg_chipVersionRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &wmssVersionRfswInfo,
    { "wmssVersionRfswInfo_cal", "rfapi_sdk.msg_wmssVersionRfswInfo.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &nr5gTechTypeNvGetTechType,
    { "nr5gTechTypeNvGetTechType", "rfapi_sdk.msg_nr5gTechTypeNvGetTechType.type",
    FT_UINT8, BASE_HEX, VALS(rfapi_duplex_mode_string), 0x0,
    NULL, HFILL } },
    { &nr5gTechTypeHwGetTechType,
    { "nr5gTechTypeHwGetTechType", "rfapi_sdk.msg_nr5gTechTypeHwGetTechType.len_body",
    FT_UINT8, BASE_HEX, VALS(rfapi_duplex_mode_string), 0x0,
    NULL, HFILL } },
    { &sdrSensorNumTemperature,
    { "sdrSensorNumTemperature", "rfapi_sdk.msg_sdrSensorNumTemperature.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &sdrTempTemperature,
    { "sdrTempTemperature", "rfapi_sdk.msg_sdrTempTemperature.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txPathTemperature,
    { "txPathTemperature", "rfapi_sdk.msg_txPathTemperature.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &txTempTemperature,
    { "txTempTemperature", "rfapi_sdk.msg_txTempTemperature.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &moduleAlarmMaskAlarm,
    { "moduleAlarmMaskAlarm", "rfapi_sdk.msg_moduleAlarmMaskAlarm.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numPathAlarm,
    { "numPathAlarm", "rfapi_sdk.msg_numPathAlarm.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathIdAlarm,
    { "pathIdAlarm", "rfapi_sdk.msg_pathIdAlarm.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &alarmMaskAlarm,
    { "alarmMaskAlarm", "rfapi_sdk.msg_alarmMaskAlarm.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &rxGainStateAlarm,
    { "rxGainStateAlarm", "rfapi_sdk.msg_rxGainStateAlarm.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &temperatureAlarm,
    { "measTemperatureAlarm", "rfapi_sdk.msg_temperatureAlarm.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &aclrlAlarm,
    { "aclrlAlarm", "rfapi_sdk.msg_aclrlAlarm.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &aclruAlarm,
    { "aclruAlarm", "rfapi_sdk.msg_aclruAlarm.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &measTxPowerAlarm,
    { "measTxPowerAlarm", "rfapi_sdk.msg_measTxPowerAlarm.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &setTxPowerAlarm,
    { "setTxPowerAlarm", "rfapi_sdk.msg_setTxPowerAlarm.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &dpdFailureAclrThreshold,
    { "dpdFailureAclrThreshold", "rfapi_sdk.msg_dpdFailureAclrThreshold.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &dpdTrainingAclrThreshold,
    { "dpdTrainingAclrThreshold", "rfapi_sdk.msg_dpdTrainingAclrThreshold.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &periodicDpdTimer,
    { "periodicDpdTimer", "rfapi_sdk.msg_periodicDpdTimer.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxPerformanceTemp,
    { "maxPerformanceTemp", "rfapi_sdk.msg_maxPerformanceTemp.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minPerformanceTemp,
    { "minPerformanceTemp", "rfapi_sdk.msg_minPerformanceTemp.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxOperatingTemp,
    { "maxOperatingTemp", "rfapi_sdk.msg_maxOperatingTemp.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minOperatingTemp,
    { "minOperatingTemp", "rfapi_sdk.msg_minOperatingTemp.len_body",
    FT_INT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &calIdTrgr,
    { "calIdTrgr", "rfapi_sdk.msg_calIdTrgr.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &maxTxPowerTolerance,
    { "maxTxPowerTolerance", "rfapi_sdk.msg_maxTxPowerTolerance.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &minTxPowerTolerance,
    { "minTxPowerTolerance", "rfapi_sdk.msg_minTxPowerTolerance.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &aclrLGetAclr,
    { "aclrLGetAclr", "rfapi_sdk.msg_aclrLGetAclr.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &aclrUGetAclr,
    { "aclrUGetAclr", "rfapi_sdk.msg_aclrUGetAclr.len_body",
    FT_INT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &aclrReqIdx,
    { "aclrReqIdx", "rfapi_sdk.msg_aclrReqIdx.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &nCCGetAclr,
    { "nCCGetAclr", "rfapi_sdk.msg_nCCGetAclr.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathIdGetAclr,
    { "pathIdGetAclr", "rfapi_sdk.msg_pathIdGetAclr.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &fetchTypeGetAclr,
    { "fetchTypeGetAclr", "rfapi_sdk.msg_fetchTypeGetAclr.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &backOffGaindBm100TxPowerBackoff,
    { "backOffGaindBm100TxPowerBackoff", "rfapi_sdk.msg_backOffGaindBm100TxPowerBackoff.len_body",
    FT_UINT32, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathIdNLRxagc,
    { "pathIdNLRxagc", "rfapi_sdk.msg_pathIdNLRxagc.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &gainIdxNLRxagc,
    { "gainIdxNLRxagc", "rfapi_sdk.msg_gainIdxNLRxagc.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &forceGainNLRxagc,
    { "forceGainNLRxagc", "rfapi_sdk.msg_forceGainNLRxagc.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numRxPathsNLRxagc,
    { "numRxPathsNLRxagc", "rfapi_sdk.msg_numRxPathsNLRxagc.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &numRxPathsNLConvgs,
    { "numRxPathsNLConvgs", "rfapi_sdk.msg_numRxPathsNLConvgs.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &pathIdNLConvgs,
    { "pathIdNLConvgs", "rfapi_sdk.msg_pathIdNLConvgs.len_body",
    FT_UINT16, BASE_HEX_DEC, NULL, 0x0,
    NULL, HFILL } },
    { &gainIdxNLConvgs,
    { "gainIdxNLConvgs", "rfapi_sdk.msg_gainIdxNLConvgs.len_body",
    FT_UINT8, BASE_HEX_DEC, NULL, 0x0,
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
    case RF_GET_CAPABILITIES_REQ:
    case RF_GET_TEMPERATURE_REQ:
    case RF_GET_RFSW_INFO_REQ:
    case RF_GET_TECH_TYPE_REQ:
    case RF_STOP_REQ:
    case RF_NL_GET_CONV_GS_REQ:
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
    if(Num1_PDU_TLVs == 2)
    {
      proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId3, tvb, *plen, sizeof(pathIdt), pathIdt);
      *plen += sizeof(pathIdt);
    }
    if(Num1_PDU_TLVs == 3)
    {
      proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId4, tvb, *plen, sizeof(pathIdt), pathIdt);
      *plen += sizeof(pathIdt);
    }
    txPowerDbmt = sci_tvb_get_ntohs(tvb, *plen);
    var = (short)txPowerDbmt;
    proto_tree_add_int(rfapi_sdk_msg_dsc20, txPowerDbm, tvb, *plen, sizeof(txPowerDbmt), var);
    *plen += sizeof(txPowerDbmt);
  }
}

static void
dissect_rf_set_thresholds_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  gint16 maxPerformanceTempt;
  gint16 minPerformanceTempt;
  gint16 maxOperatingTempt;
  gint16 minOperatingTempt;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  maxPerformanceTempt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, maxPerformanceTemp, tvb, *plen,
                       sizeof(maxPerformanceTempt), maxPerformanceTempt);
  *plen += sizeof(maxPerformanceTempt);

  minPerformanceTempt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, minPerformanceTemp, tvb, *plen,
                       sizeof(minPerformanceTempt), minPerformanceTempt);
  *plen += sizeof(minPerformanceTempt);

  maxOperatingTempt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, maxOperatingTemp, tvb, *plen,
                       sizeof(maxOperatingTempt), maxOperatingTempt);
  *plen += sizeof(maxOperatingTempt);

  minOperatingTempt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, minOperatingTemp, tvb, *plen,
                       sizeof(minOperatingTempt), minOperatingTempt);
  *plen += sizeof(minOperatingTempt);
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
dissect_rf_get_tx_power_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 txReqIdxTemp;
  guint8 scsTemp;
  guint8 txPathIdTemp;
  guint16 sfnTemp;
  guint8 slotTemp;
  guint8 startSymbolTemp;
  guint8 numSymbolsTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  txReqIdxTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, txReqIdxTxPower, tvb, *plen,
                       sizeof(txReqIdxTemp), txReqIdxTemp);
  *plen += sizeof(txReqIdxTemp);
  scsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, scsTxPower, tvb, *plen,
                      sizeof(scsTemp), scsTemp);
  *plen += sizeof(scsTemp);
  txPathIdTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, txPathIdTxPower, tvb, *plen,
                      sizeof(txPathIdTemp), txPathIdTemp);
  *plen += sizeof(txPathIdTemp);
  sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, sfnTxPower, tvb, *plen,
                      sizeof(sfnTemp), sfnTemp);
  *plen += sizeof(sfnTemp);
  slotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, slotTxPower, tvb, *plen,
                      sizeof(slotTemp), slotTemp);
  *plen += sizeof(slotTemp);
  startSymbolTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, startSymbolTxPower, tvb, *plen,
                      sizeof(startSymbolTemp), startSymbolTemp);
  *plen += sizeof(startSymbolTemp);
  numSymbolsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, numSymbolsTxPower, tvb, *plen,
                      sizeof(numSymbolsTemp), numSymbolsTemp);
  *plen += sizeof(numSymbolsTemp);
}

static void
dissect_rf_get_aclr_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 aclrIdxTemp;
  guint16 pathIdTemp;
  guint8 fetchTypeTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  aclrIdxTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, aclrReqIdx, tvb, *plen,
                       sizeof(aclrIdxTemp), aclrIdxTemp);
  *plen += sizeof(aclrIdxTemp);
  pathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, pathIdGetAclr, tvb, *plen,
                      sizeof(pathIdTemp), pathIdTemp);
  *plen += sizeof(pathIdTemp);
  fetchTypeTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, fetchTypeGetAclr, tvb, *plen,
                      sizeof(fetchTypeTemp), fetchTypeTemp);
  *plen += sizeof(fetchTypeTemp);
}

static void
dissect_rf_get_rl_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 rlReqIdxTemp;
  guint8 txPathIdGetRlTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  rlReqIdxTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, rlReqIdx, tvb, *plen,
                       sizeof(rlReqIdxTemp), rlReqIdxTemp);
  *plen += sizeof(rlReqIdxTemp);
  txPathIdGetRlTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, txPathIdGetRl, tvb, *plen,
                      sizeof(txPathIdGetRlTemp), txPathIdGetRlTemp);
  *plen += sizeof(txPathIdGetRlTemp);
}

static void
dissect_rf_rxagc_ctrl_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint8     enableTemp;
  guint8     antBitmaskTemp;
  guint8     initialGainStateTemp;
  gint8      criticalThresholdTemp;
  gint8      upThresholdTemp;
  gint8      downThresholdTemp;
  guint16    numberOfSlotsTemp;
  guint8     nominalStepTemp;
  guint8     criticalStepTemp;
  guint32    delayUsecTemp;
  guint32    rssiIntegTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  enableTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, enableRxagc, tvb, *plen,
                       sizeof(enableTemp), enableTemp);
  *plen += sizeof(enableTemp);
  antBitmaskTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, antBitmaskRxagc, tvb, *plen,
                      sizeof(antBitmaskTemp), antBitmaskTemp);
  *plen += sizeof(antBitmaskTemp);
  initialGainStateTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, initialGainStateRxagc, tvb, *plen,
                      sizeof(initialGainStateTemp), initialGainStateTemp);
  *plen += sizeof(initialGainStateTemp);
  criticalThresholdTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, criticalThresholdRxagc, tvb, *plen,
                      sizeof(criticalThresholdTemp), criticalThresholdTemp);
  *plen += sizeof(criticalThresholdTemp);
  upThresholdTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, upThresholdRxagc, tvb, *plen,
                      sizeof(upThresholdTemp), upThresholdTemp);
  *plen += sizeof(upThresholdTemp);
  downThresholdTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, downThresholdRxagc, tvb, *plen,
                      sizeof(downThresholdTemp), downThresholdTemp);
  *plen += sizeof(downThresholdTemp);
  numberOfSlotsTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, numberOfSlotsRxagc, tvb, *plen,
                      sizeof(numberOfSlotsTemp), numberOfSlotsTemp);
  *plen += sizeof(numberOfSlotsTemp);
  nominalStepTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, nominalStepRxagc, tvb, *plen,
                      sizeof(nominalStepTemp), nominalStepTemp);
  *plen += sizeof(nominalStepTemp);
  criticalStepTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, criticalStepRxagc, tvb, *plen,
                      sizeof(criticalStepTemp), criticalStepTemp);
  *plen += sizeof(criticalStepTemp);
  delayUsecTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, delayUsecRxagc, tvb, *plen,
                      sizeof(delayUsecTemp), delayUsecTemp);
  *plen += sizeof(delayUsecTemp);
  rssiIntegTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, rssiIntegRxagc, tvb, *plen,
                      sizeof(rssiIntegTemp), rssiIntegTemp);
  *plen += sizeof(rssiIntegTemp);
}

static void
dissect_rf_get_wbrssi_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16 wbrssiReqIdxTemp;
  guint8 scsTemp;
  guint16 sfnTemp;
  guint8 slotTemp;
  guint8 numSlotTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  wbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, wbrssiReqIdxWbrssi, tvb, *plen,
                       sizeof(wbrssiReqIdxTemp), wbrssiReqIdxTemp);
  *plen += sizeof(wbrssiReqIdxTemp);
  sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, sfnWbrssi, tvb, *plen,
                      sizeof(sfnTemp), sfnTemp);
  *plen += sizeof(sfnTemp);
  slotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, slotWbrssi, tvb, *plen,
                      sizeof(slotTemp), slotTemp);
  *plen += sizeof(slotTemp);
  scsTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, scsWbrssi, tvb, *plen,
                      sizeof(scsTemp), scsTemp);
  *plen += sizeof(scsTemp);
  numSlotTemp = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, numSlotsWbrssi, tvb, *plen,
                      sizeof(numSlotTemp), numSlotTemp);
  *plen += sizeof(numSlotTemp);
}

static void
dissect_rf_set_dpd_params_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  gint32 dpdTrainingAclrThresholdt;
  gint32 dpdFailureAclrThresholdt;
  guint32 periodicDpdTimert;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  dpdTrainingAclrThresholdt = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, dpdTrainingAclrThreshold, tvb, *plen,
                       sizeof(dpdTrainingAclrThresholdt), dpdTrainingAclrThresholdt);
  *plen += sizeof(dpdTrainingAclrThresholdt);

  dpdFailureAclrThresholdt = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, dpdFailureAclrThreshold, tvb, *plen,
                       sizeof(dpdFailureAclrThresholdt), dpdFailureAclrThresholdt);
  *plen += sizeof(dpdFailureAclrThresholdt);

  periodicDpdTimert = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, periodicDpdTimer, tvb, *plen,
                       sizeof(periodicDpdTimert), periodicDpdTimert);
  *plen += sizeof(periodicDpdTimert);
}

static void
dissect_rf_tx_power_accuracy_thres_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  gint32 maxTxPowerTolerancet;
  gint32 minTxPowerTolerancet;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  maxTxPowerTolerancet = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, maxTxPowerTolerance, tvb, *plen,
                       sizeof(maxTxPowerTolerancet), maxTxPowerTolerancet);
  *plen += sizeof(maxTxPowerTolerancet);

  minTxPowerTolerancet = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_int(rfapiSdkMsgDsc, minTxPowerTolerance, tvb, *plen,
                       sizeof(minTxPowerTolerancet), minTxPowerTolerancet);
  *plen += sizeof(minTxPowerTolerancet);
}

static void
dissect_rf_cal_trgr_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 calIdTrgrt;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  calIdTrgrt = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, calIdTrgr, tvb, *plen,
                       sizeof(calIdTrgrt), calIdTrgrt);
  *plen += sizeof(calIdTrgrt);
}

static void
dissect_rf_tx_power_backoff_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 backOffGaindBm100TxPowerBackofft;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  backOffGaindBm100TxPowerBackofft = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, backOffGaindBm100TxPowerBackoff, tvb, *plen,
                       sizeof(backOffGaindBm100TxPowerBackofft), backOffGaindBm100TxPowerBackofft);
  *plen += sizeof(backOffGaindBm100TxPowerBackofft);
}

static void
dissect_rf_nl_rxagc_ctrl_req(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16   pathIdNLRxagct;
  guint8    gainIdxNLRxagct;
  guint8    forceGainNLRxagct;
  guint8    numRxPathsNLRxagct;
  guint8     numRxPathsItr;
  guint8     sizePerIterartion = 0;
  proto_item* ti;
  proto_tree* rfapSdkMsgDsc = NULL;
  proto_tree* rfapiSdkMsgDsc20 = NULL;

  rfapSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  forceGainNLRxagct = tvb_get_guint8(tvb, *plen);
  proto_tree_add_uint(rfapSdkMsgDsc, forceGainNLRxagc, tvb, *plen,
                 sizeof(forceGainNLRxagct),forceGainNLRxagct);
  *plen += sizeof(forceGainNLRxagct);

  numRxPathsNLRxagct = tvb_get_guint8(tvb, *plen);
  sizePerIterartion = sizeof(pathIdNLRxagct) + sizeof(gainIdxNLRxagct);
  proto_tree_add_uint(rfapSdkMsgDsc, numRxPathsNLRxagc, tvb, *plen,
                      sizeof(numRxPathsNLRxagct),numRxPathsNLRxagct);
  *plen += sizeof(numRxPathsNLRxagct);

  for(numRxPathsItr = 0; numRxPathsItr < numRxPathsNLRxagct; numRxPathsItr++)
  {
    ti = proto_tree_add_protocol_format(rfapSdkMsgDsc, proto_rfapi_sdk, tvb, *plen,
                                        sizePerIterartion,"rxPath: %d",numRxPathsItr);
    rfapiSdkMsgDsc20 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
    pathIdNLRxagct = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, pathIdNLRxagc, tvb, *plen,
                       sizeof(pathIdNLRxagct),pathIdNLRxagct);
    *plen += sizeof(pathIdNLRxagct);
    gainIdxNLRxagct = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, gainIdxNLRxagc, tvb, *plen,
                       sizeof(gainIdxNLRxagct),gainIdxNLRxagct);
    *plen += sizeof(gainIdxNLRxagct);
  }
}

static void
dissect_rf_alarm_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statust;
  guint32 moduleAlarmMaskt;
  guint16 numPathAlarmt;
  guint16 pathIdt;
  guint16 alarmMaskt;
  guint16 numAlarmt;
  gint16 rxGainStatet;
  gint16 temperaturet;
  gint32 aclrlt;
  gint32 aclrut;
  gint32 numCarrierAlarmt;
  gint32 measTxPowert;
  gint32 setTxPowert;
  guint8 sizePerIteration = 0;
  guint8 sizePerIteration1 = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_item* ti2;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;
  proto_tree* rfapi_sdk_msg_dsc30 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statust = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statust), statust);
  *plen += sizeof(statust);
  if(statust == 0)
  {
      moduleAlarmMaskt = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc, moduleAlarmMaskAlarm, tvb, *plen,
                          sizeof(moduleAlarmMaskt), moduleAlarmMaskt);
      *plen += sizeof(moduleAlarmMaskt);
      numPathAlarmt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc, numPathAlarm, tvb, *plen, sizeof(numPathAlarmt),
                          numPathAlarmt);
      *plen += sizeof(numPathAlarmt);
      sizePerIteration = sizeof(pathIdt) + sizeof(alarmMaskt) + sizeof(rxGainStatet) +
                         sizeof(temperaturet) + sizeof(aclrlt) + sizeof(aclrut);
      for (numAlarmt = 0; numAlarmt < numPathAlarmt; numAlarmt++)
      {
        ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                             *plen, sizePerIteration,"numPathAlarm[%d]",
                                              numAlarmt);
        rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
        pathIdt = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathIdAlarm, tvb, *plen,
                            sizeof(pathIdt), pathIdt);
        *plen += sizeof(pathIdt);
        alarmMaskt = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc20, alarmMaskAlarm, tvb, *plen,
                            sizeof(alarmMaskt), alarmMaskt);
        *plen += sizeof(alarmMaskt);
        rxGainStatet = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_int(rfapi_sdk_msg_dsc20, rxGainStateAlarm, tvb, *plen,
                          sizeof(rxGainStatet), rxGainStatet);
        *plen += sizeof(rxGainStatet);

        temperaturet = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_int(rfapi_sdk_msg_dsc20, temperatureAlarm, tvb, *plen,
                          sizeof(temperaturet), temperaturet);
        *plen += sizeof(temperaturet);
        sizePerIteration1 = sizeof(aclrlt) + sizeof(aclrut);

        for(numCarrierAlarmt = 0; numCarrierAlarmt < NUM_CARRIERS; numCarrierAlarmt++)
        {
            ti2 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc20, proto_rfapi_sdk, tvb,
                                             *plen, sizePerIteration1,"numCarrierAlarm[%d]",
                                              numCarrierAlarmt);
            rfapi_sdk_msg_dsc30 = proto_item_add_subtree(ti2, ett_rfapi_sdk_msg_data_subtree2);

            aclrlt = sci_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_int(rfapi_sdk_msg_dsc30, aclrlAlarm, tvb, *plen,
                              sizeof(aclrlt), aclrlt);
            *plen += sizeof(aclrlt);

            aclrut = sci_tvb_get_ntohl(tvb, *plen);
            proto_tree_add_int(rfapi_sdk_msg_dsc30, aclruAlarm, tvb, *plen,
                              sizeof(aclrut), aclrut);
            *plen += sizeof(aclrut);
        }

        measTxPowert = sci_tvb_get_ntohl(tvb, *plen);
        proto_tree_add_int(rfapi_sdk_msg_dsc20, measTxPowerAlarm, tvb, *plen,
                          sizeof(measTxPowert), measTxPowert);
        *plen += sizeof(measTxPowert);

        setTxPowert = sci_tvb_get_ntohl(tvb, *plen);
        proto_tree_add_int(rfapi_sdk_msg_dsc20, setTxPowerAlarm, tvb, *plen,
                          sizeof(setTxPowert), setTxPowert);
        *plen += sizeof(setTxPowert);
      }
  }
}

static guint16
get_correct_pack_length_rssi(void)
{
  /* packet_size_till_ith_from_last is the sum of size of elements in RSSI ind
   * starting from last element to ith element
   */
  guint16 packetSize[5] = {0, 6, 5, 4, 2};
  guint16 sum = 0;
  if(locationBrokenWbrssi >= 5)
  {
    return -1;
  }
  sum += packetSize[locationBrokenWbrssi];
  if(ifHalfBrokenWbrssi)
  {
    sum -= 1;
  }
  return sum;
}

static void
set_iterators(int id)
{
  if(id == SET_ITERATORS_GET_WBRSSI_IND)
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
      numPathsItrWrssi += 1;
    }
  }
}

static void
dissect_rf_get_wbrssi_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  guint16  wbrssiReqIdxTemp;
  guint8   scsTemp;
  guint16  sfnTemp;
  guint8   slotTemp;
  guint8   numRxPathsTemp;
  guint8   numSlotsTemp;
  guint8   numPathsItr;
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
  guint8 secondHalfPacket;
  guint16 packLen;
  proto_item* ti;
  proto_tree* rfapiSdkMsgDsc = NULL;
  proto_tree* rfapiSdkMsgDsc20 = NULL;
  gint16 packs = vend_spec_len;
  gint16 sizeOfDataBeforeLoop;
  gint16 sizeOfDataPacket;
  sizeOfDataBeforeLoop = sizeof(statusTemp) + sizeof(wbrssiReqIdxTemp) +
                         sizeof(sfnTemp) + sizeof(slotTemp) + sizeof(scsTemp) +
                         sizeof(numRxPathsTemp) + sizeof(numSlotsTemp);
  sizeOfDataPacket = sizeof(dataValidTemp) + sizeof(rxPathIdTemp) +
                     sizeof(symSfnTemp) + sizeof(symSlotTemp) +
                     sizeof(symIdxTemp) + sizeof(symbRSSIdBFSTemp) +
                     sizeof(rxGaindBTemp) + sizeof(lnaGainStateTemp);

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  if(segment == 0)
  {
    statusTemp = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen,
                        sizeof(statusTemp), statusTemp);
    if(statusTemp != 0)
    {
      return;
    }
    *plen += sizeof(statusTemp);
    wbrssiReqIdxTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, wbrssiReqIdxWbrssi, tvb, *plen,
                        sizeof(wbrssiReqIdxTemp), wbrssiReqIdxTemp);
    *plen += sizeof(wbrssiReqIdxTemp);
    sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, sfnWbrssi, tvb, *plen,
                        sizeof(sfnTemp), sfnTemp);
    *plen += sizeof(sfnTemp);
    slotTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, slotWbrssi, tvb, *plen,
                        sizeof(slotTemp), slotTemp);
    *plen += sizeof(slotTemp);
    scsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, scsWbrssi, tvb, *plen,
                        sizeof(scsTemp), scsTemp);
    *plen += sizeof(scsTemp);
    numRxPathsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, numRxPathsWbrssi, tvb, *plen,
                        sizeof(numRxPathsTemp), numRxPathsTemp);
    *plen += sizeof(numRxPathsTemp);
    numSlotsTemp = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, numSlotsWbrssi, tvb, *plen,
                        sizeof(numSlotsTemp), numSlotsTemp);
    *plen += sizeof(numSlotsTemp);
    numPathsItrWrssi = 0;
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
  for(numPathsItr = numPathsItrWrssi; numPathsItr < numRxPathsTemp; numPathsItr++)
  {
    for(numSlotsItr = numSlotsItrWbrssi; numSlotsItr < numSlotsWbrssiG && packs > 0;
        numSlotsItr++)
    {
      for(numSymbolsItr = numSymbolsItrWbrssi; numSymbolsItr < NUM_SYMBOLS_PER_SLOT &&
          packs > 0; numSymbolsItr++)
      {
        numPathsItrWrssi = numPathsItr;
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
        ti = proto_tree_add_protocol_format(rfapiSdkMsgDsc, proto_rfapi_sdk, tvb, *plen, packLen,
        "Path[%d] Slot[%d] Symbol[%d]", numPathsItr, numSlotsItr, numSymbolsItr);
        rfapiSdkMsgDsc20 = proto_item_add_subtree(ti, ett_rfapi_sdk_msg_data_subtree1);
        if(packs < sizeof(dataValidTemp) && packs != 0)
        {
          locationBrokenWbrssi = FIRST_PARAM;
          ifHalfBrokenWbrssi = PARAM_IS_BROKEN;
          firstHalfPacketWbrssi = tvb_get_guint8(tvb, *plen);
          return;
        }
        if(packs >= sizeof(dataValidTemp) && (locationBrokenWbrssi == FIRST_PARAM ||
           locationBrokenWbrssi == NO_PARAM))
        {
          packs -= sizeof(dataValidTemp);
          dataValidTemp = tvb_get_guint8(tvb, *plen);
          proto_tree_add_uint(rfapiSdkMsgDsc20, dataValidWbrssi, tvb, *plen,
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
            packs -= sizeof(rxPathIdTemp) / 2;
            secondHalfPacket = tvb_get_guint8(tvb, *plen);
            rxPathIdTemp = (secondHalfPacket << SECOND_HALF_PACKET_BITS)
                            | (firstHalfPacketWbrssi);
            proto_tree_add_uint(rfapiSdkMsgDsc20, rxPathIdWbrssi, tvb, *plen,
                                sizeof(rxPathIdTemp) / 2, (guint16)rxPathIdTemp);
            *plen += sizeof(rxPathIdTemp) / 2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxPathIdTemp);
            rxPathIdTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapiSdkMsgDsc20, rxPathIdWbrssi, tvb, *plen,
                                sizeof(rxPathIdTemp), (guint16)rxPathIdTemp);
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
            packs -= sizeof(symSfnTemp) / 2;
            secondHalfPacket = tvb_get_guint8(tvb, *plen);
            symSfnTemp = (secondHalfPacket << SECOND_HALF_PACKET_BITS)
                          | (firstHalfPacketWbrssi);
            proto_tree_add_uint(rfapiSdkMsgDsc20, symSfnWbrssi, tvb, *plen,
                                sizeof(symSfnTemp) / 2, (guint16)symSfnTemp);
            *plen += sizeof(symSfnTemp) / 2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(symSfnTemp);
            symSfnTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapiSdkMsgDsc20, symSfnWbrssi, tvb, *plen,
                                sizeof(symSfnTemp), (guint16)symSfnTemp);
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
          proto_tree_add_uint(rfapiSdkMsgDsc20, symSlotWbrssi, tvb, *plen,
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
          proto_tree_add_uint(rfapiSdkMsgDsc20, symIdxWbrssi, tvb, *plen,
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
          proto_tree_add_uint(rfapiSdkMsgDsc20, lnaGainStateWbrssi, tvb, *plen,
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
            packs -= sizeof(symbRSSIdBFSTemp) / 2;
            secondHalfPacket = tvb_get_guint8(tvb, *plen);
            symbRSSIdBFSTemp = (secondHalfPacket << SECOND_HALF_PACKET_BITS)
                                | (firstHalfPacketWbrssi);
            proto_tree_add_int(rfapiSdkMsgDsc20, symbRSSIdBFSWbrssi, tvb, *plen,
                               sizeof(symbRSSIdBFSTemp) / 2, (gint16)symbRSSIdBFSTemp);
            *plen += sizeof(symbRSSIdBFSTemp) / 2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(symbRSSIdBFSTemp);
            symbRSSIdBFSTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_int(rfapiSdkMsgDsc20, symbRSSIdBFSWbrssi, tvb, *plen,
                               sizeof(symbRSSIdBFSTemp), (gint16)symbRSSIdBFSTemp);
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
            packs -= sizeof(rxGaindBTemp) / 2;
            secondHalfPacket = tvb_get_guint8(tvb, *plen);
            rxGaindBTemp = (secondHalfPacket << SECOND_HALF_PACKET_BITS)
                            | (firstHalfPacketWbrssi);
            proto_tree_add_int(rfapiSdkMsgDsc20, rxGaindBWbrssi, tvb, *plen,
                               sizeof(rxGaindBTemp) / 2, (gint16)rxGaindBTemp);
            *plen += sizeof(rxGaindBTemp) / 2;
            ifHalfBrokenWbrssi = NO_PARAM;
            locationBrokenWbrssi = NO_PARAM;
          }
          else
          {
            packs -= sizeof(rxGaindBTemp);
            rxGaindBTemp = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_int(rfapiSdkMsgDsc20, rxGaindBWbrssi, tvb, *plen,
                               sizeof(rxGaindBTemp), (gint16)rxGaindBTemp);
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
dissect_rf_config_req_v2(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint16  numCarrierst;
  guint16  bandt;
  guint32  bandwidth1t;
  guint32  frequencyRxt;
  guint32  frequencyTxt;
  guint16  rxPathIdt = 0;
  guint16  txPathIdt = 0;
  guint16  carrierIdt;
  guint16  numCarr;
  guint8 sizePerIteration = 0;
  proto_tree* rfapiSdkMsgDsc = NULL;
  proto_item* ti1;
  proto_tree* rfapiSdkMsgDsc20 = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  numCarrierst = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, numCarriers, tvb, *plen, sizeof(numCarrierst),
                      numCarrierst);
  *plen += sizeof(numCarrierst);
  bandt = sci_tvb_get_ntohs(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, band, tvb, *plen, sizeof(bandt), bandt);
  *plen += sizeof(bandt);
  sizePerIteration = sizeof(carrierIdt) + sizeof(bandwidth1t)
                   + sizeof(frequencyRxt) + sizeof(rxPathIdt)
                   + sizeof(frequencyTxt)+ sizeof(txPathIdt);
  for (numCarr = 0; numCarr < numCarrierst; numCarr++)
  {
    rxPathIdt = 0;
    txPathIdt = 0;
    ti1 = proto_tree_add_protocol_format(rfapiSdkMsgDsc, proto_rfapi_sdk, tvb, *plen,
                                         sizePerIteration,"Carrier[%d]",
                                         numCarr);
    rfapiSdkMsgDsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    carrierIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, carrierId, tvb, *plen, sizeof(carrierIdt),
                        carrierIdt);
    *plen += sizeof(carrierIdt);
    bandwidth1t = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, bandwidth1, tvb, *plen, sizeof(bandwidth1t),
                        bandwidth1t);
    *plen += sizeof(bandwidth1t);
    frequencyRxt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, frequencyRx, tvb, *plen, sizeof(frequencyRxt),
                        frequencyRxt);
    *plen += sizeof(frequencyRxt);
    rxPathIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, rxPathBitmask, tvb, *plen, sizeof(rxPathIdt),
                        rxPathIdt);
    *plen += sizeof(rxPathIdt);
    frequencyTxt = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, frequencyTx, tvb, *plen, sizeof(frequencyTxt),
                        frequencyTxt);
    *plen += sizeof(frequencyTxt);
    txPathIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc20, txPathBitmask, tvb, *plen, sizeof(txPathIdt),
                        txPathIdt);
    *plen += sizeof(txPathIdt);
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
  guint8 sizePerSubIteration = 0;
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
  sizePerIteration = sizeof(carrierIdt) + sizeof(bandwidth1t)
                   + sizeof(frequency1t) + sizeof(pathIdt);
  for (num_carr = 0; num_carr < numCarrierst; num_carr++)
  {
    ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb, *plen,
                                         sizePerIteration,"Carrier[%d]",
                                         num_carr);
    rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
    carrierIdt = sci_tvb_get_ntohs(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, carrierId, tvb, *plen, sizeof(carrierIdt),
                        carrierIdt);
    *plen += sizeof(carrierIdt);
    bandwidth1t = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, bandwidth1, tvb, *plen, sizeof(bandwidth1t),
                        bandwidth1t);
    *plen += sizeof(bandwidth1t);
    frequency1t = sci_tvb_get_ntohl(tvb, *plen);
    proto_tree_add_uint(rfapi_sdk_msg_dsc20, frequency1, tvb, *plen, sizeof(frequency1t),
                        frequency1t);
    *plen += sizeof(frequency1t);

    for(num_path = 0; num_path < numPathsPerCarriert; num_path++)
    {
        pathIdt = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapi_sdk_msg_dsc20, pathId, tvb, *plen, sizeof(pathIdt), pathIdt);
        *plen += sizeof(pathIdt);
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
dissect_rf_config_rsp_v2(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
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
dissect_rf_get_tx_power_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_get_rl_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  status_temp;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  status_temp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(status_temp), status_temp);
  *plen += sizeof(status_temp);
}

static void
dissect_rf_get_capabilities_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  guint8 maxComponentCarrierst;
  guint16 numBandst;
  guint16 bandt;
  guint16 numBandwidthst;
  guint16 bandwidthsSupportedt;
  guint8 sizePerIteration = 0;
  guint16 numBandItr;
  guint16 numBandwidthsItr;
  proto_tree* rfapiSdkMsgDsc = NULL;
  proto_item* ti1;
  proto_tree* rfapiSdkMsgDsc20 = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
  if(statusTemp == 0)
  {
      numBandst = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, numBandsCapabilities, tvb, *plen,
                          sizeof(numBandst), numBandst);
      *plen += sizeof(numBandst);
      sizePerIteration = sizeof(bandt) + sizeof(maxComponentCarrierst) + sizeof(numBandwidthst)
                          + sizeof(bandwidthsSupportedt);
      for (numBandItr = 0; numBandItr < numBandst; numBandItr++)
      {
        ti1 = proto_tree_add_protocol_format(rfapiSdkMsgDsc, proto_rfapi_sdk, tvb,
                                             *plen, sizePerIteration,"band[%d]",
                                              numBandItr);
        rfapiSdkMsgDsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree1);
        bandt = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapiSdkMsgDsc20, bandCapabilities, tvb, *plen,
                            sizeof(bandt), bandt);
        *plen += sizeof(bandt);
        maxComponentCarrierst = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapiSdkMsgDsc20, maxComponentCarriersCapabilities,
                            tvb, *plen, sizeof(maxComponentCarrierst), maxComponentCarrierst);
        *plen += sizeof(maxComponentCarrierst);
        numBandwidthst = sci_tvb_get_ntohs(tvb, *plen);
        proto_tree_add_uint(rfapiSdkMsgDsc20, numBandwidthsCapabilities, tvb, *plen,
                            sizeof(numBandwidthst), numBandwidthst);
        *plen += sizeof(numBandwidthst);
        for(numBandwidthsItr=0; numBandwidthsItr < numBandwidthst; numBandwidthsItr++)
        {
            bandwidthsSupportedt = sci_tvb_get_ntohs(tvb, *plen);
            proto_tree_add_uint(rfapiSdkMsgDsc20, bandwidthsSupportedCapabilities, tvb,
                                *plen, sizeof(bandwidthsSupportedt), bandwidthsSupportedt);
            *plen += sizeof(bandwidthsSupportedt);
        }
      }
  }
}
static void
dissect_rf_get_temperature_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statusTemp;
  guint8  pathTemp;
  guint8  sdrSensorNumTemp;
  gint32  temperatureTemp;

  guint16 numTrxDevicesItr;
  guint16 sensorNumItr;
  guint16 packLen;

  proto_item* tiDevices;
  proto_tree* rfapiSdkMsgDsc = NULL;
  proto_tree* rfapiSdkMsgDsc1 = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen,
                      sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
  if(statusTemp == 0)
  {
      packLen = sizeof(sdrSensorNumTemp) + sizeof(temperatureTemp);
      for(sensorNumItr = 0; sensorNumItr < MAX_SENSOR_ON_SDR; sensorNumItr++)
      {
        tiDevices = proto_tree_add_protocol_format(rfapiSdkMsgDsc,
          proto_rfapi_sdk, tvb, *plen, packLen, "SDR SensorNum[%d]", sensorNumItr);

        rfapiSdkMsgDsc1 = proto_item_add_subtree(tiDevices,
          ett_rfapi_sdk_msg_data_subtree1);

        sdrSensorNumTemp = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapiSdkMsgDsc1, sdrSensorNumTemperature, tvb, *plen,
                            sizeof(sdrSensorNumTemp), sdrSensorNumTemp);
        *plen += sizeof(sdrSensorNumTemp);

        temperatureTemp = sci_tvb_get_ntohl(tvb, *plen);
        proto_tree_add_int(rfapiSdkMsgDsc1, sdrTempTemperature, tvb, *plen,
                           sizeof(temperatureTemp), temperatureTemp);
        *plen += sizeof(temperatureTemp);
      }
      packLen = sizeof(pathTemp) + sizeof(temperatureTemp);
      for(numTrxDevicesItr = 0; numTrxDevicesItr < MAX_NUM_TX_PATHS; numTrxDevicesItr++)
      {
        tiDevices = proto_tree_add_protocol_format(rfapiSdkMsgDsc,
          proto_rfapi_sdk, tvb, *plen, packLen, "TX Path Num[%d]", numTrxDevicesItr);

        rfapiSdkMsgDsc1 = proto_item_add_subtree(tiDevices,
          ett_rfapi_sdk_msg_data_subtree1);

        pathTemp = tvb_get_guint8(tvb, *plen);
        proto_tree_add_uint(rfapiSdkMsgDsc1, txPathTemperature, tvb, *plen,
                            sizeof(pathTemp), pathTemp);
        *plen += sizeof(pathTemp);

        temperatureTemp = sci_tvb_get_ntohl(tvb, *plen);
        proto_tree_add_int(rfapiSdkMsgDsc1, txTempTemperature, tvb, *plen,
                           sizeof(temperatureTemp), temperatureTemp);
        *plen += sizeof(temperatureTemp);
      }
  }
}

static void
dissect_rf_get_rfsw_info_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statusTemp;
  guint16 nvStaticVersionTemp;
  guint16 nvAlgoCalStaticVersionTemp;
  guint64 dpdNvKernelVersionTemp;
  guint64 dpdNvNonKernelVersionTemp;
  guint32 majorVersionTemp;
  guint32 minorVersionTemp;
  guint32 buildNumberTemp;
  guint32 revisionTemp;
  guint32 reservedTemp;
  guint32 rfswMajorVerTemp;
  guint32 rfswMinorVerTemp;
  guint32 rfswPatchVerTemp;
  guint32 jsonMajorVerTemp;
  guint32 jsonMinorVerTemp;
  guint32 chipVersionTemp;
  guint32 wmssVersionTemp;

  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen,
                      sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);

  if(statusTemp == 0)
  {
      nvStaticVersionTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, nvStaticVersionRfswInfo, tvb, *plen,
                          sizeof(nvStaticVersionTemp), nvStaticVersionTemp);
      *plen += sizeof(nvStaticVersionTemp);

      nvAlgoCalStaticVersionTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, nvAlgoCalStaticVersionRfswInfo, tvb, *plen,
                         sizeof(nvAlgoCalStaticVersionTemp), nvAlgoCalStaticVersionTemp);
      *plen += sizeof(nvAlgoCalStaticVersionTemp);

      dpdNvKernelVersionTemp = sci_tvb_get_ntoh64(tvb, *plen);
      proto_tree_add_uint64(rfapiSdkMsgDsc, dpdNvKernelVersionRfswInfo, tvb, *plen,
                         sizeof(dpdNvKernelVersionTemp), dpdNvKernelVersionTemp);
      *plen += sizeof(dpdNvKernelVersionTemp);

      dpdNvNonKernelVersionTemp = sci_tvb_get_ntoh64(tvb, *plen);
      proto_tree_add_uint64(rfapiSdkMsgDsc, dpdNvNonKernelVersionRfswInfo, tvb, *plen,
                         sizeof(dpdNvNonKernelVersionTemp), dpdNvNonKernelVersionTemp);
      *plen += sizeof(dpdNvNonKernelVersionTemp);

      majorVersionTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, majorVersionRfswInfo, tvb, *plen,
                         sizeof(majorVersionTemp), majorVersionTemp);
      *plen += sizeof(majorVersionTemp);

      minorVersionTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, minorVersionRfswInfo, tvb, *plen,
                         sizeof(minorVersionTemp), minorVersionTemp);
      *plen += sizeof(minorVersionTemp);

      buildNumberTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, buildNumberRfswInfo, tvb, *plen,
                         sizeof(buildNumberTemp), buildNumberTemp);
      *plen += sizeof(buildNumberTemp);

      revisionTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, revisionRfswInfo, tvb, *plen,
                         sizeof(revisionTemp), revisionTemp);
      *plen += sizeof(revisionTemp);

      reservedTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, reservedRfswInfo, tvb, *plen,
                         sizeof(reservedTemp), reservedTemp);
      *plen += sizeof(reservedTemp);

      rfswMajorVerTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, rfswMajorVerRfswInfo, tvb, *plen,
                         sizeof(rfswMajorVerTemp), rfswMajorVerTemp);
      *plen += sizeof(rfswMajorVerTemp);

      rfswMinorVerTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, rfswMinorVerRfswInfo, tvb, *plen,
                         sizeof(rfswMinorVerTemp), rfswMinorVerTemp);
      *plen += sizeof(rfswMinorVerTemp);

      rfswPatchVerTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, rfswPatchVerRfswInfo, tvb, *plen,
                         sizeof(rfswPatchVerTemp), rfswPatchVerTemp);
      *plen += sizeof(rfswPatchVerTemp);

      jsonMajorVerTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, jsonMajorVerRfswInfo, tvb, *plen,
                         sizeof(jsonMajorVerTemp), jsonMajorVerTemp);
      *plen += sizeof(jsonMajorVerTemp);

      jsonMinorVerTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, jsonMinorVerRfswInfo, tvb, *plen,
                         sizeof(jsonMinorVerTemp), jsonMinorVerTemp);
      *plen += sizeof(jsonMinorVerTemp);

      chipVersionTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, chipVersionRfswInfo, tvb, *plen,
                         sizeof(chipVersionTemp), chipVersionTemp);
      *plen += sizeof(chipVersionTemp);

      wmssVersionTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, wmssVersionRfswInfo, tvb, *plen,
                         sizeof(wmssVersionTemp), wmssVersionTemp);
      *plen += sizeof(wmssVersionTemp);
  }
}

static void
dissect_rf_get_tech_type_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statusTemp;
  guint8 nr5gTechTypeNvTemp;
  guint8 nr5gTechTypeHwTemp;

  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen,
                      sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);

  if(statusTemp == 0)
  {
      nr5gTechTypeNvTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, nr5gTechTypeNvGetTechType, tvb, *plen,
                          sizeof(nr5gTechTypeNvTemp), nr5gTechTypeNvTemp);
      *plen += sizeof(nr5gTechTypeNvTemp);

      nr5gTechTypeHwTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, nr5gTechTypeHwGetTechType, tvb, *plen,
                          sizeof(nr5gTechTypeHwTemp), nr5gTechTypeHwTemp);
      *plen += sizeof(nr5gTechTypeHwTemp);
  }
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
  if(status_temp == 0)
  {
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
dissect_rf_get_wbrssi_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_rxagc_ctrl_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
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
dissect_rf_set_dpd_params_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statust;
  gint32 dpdTrainingAclrThresholdt;
  gint32 dpdFailureAclrThresholdt;
  guint32 periodicDpdTimert;

  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  statust = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statust), statust);
  *plen += sizeof(statust);

  if(statust == 0)
  {
      dpdTrainingAclrThresholdt = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, dpdTrainingAclrThreshold, tvb, *plen,
                           sizeof(dpdTrainingAclrThresholdt), dpdTrainingAclrThresholdt);
      *plen += sizeof(dpdTrainingAclrThresholdt);

      dpdFailureAclrThresholdt = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, dpdFailureAclrThreshold, tvb, *plen,
                           sizeof(dpdFailureAclrThresholdt), dpdFailureAclrThresholdt);
      *plen += sizeof(dpdFailureAclrThresholdt);

      periodicDpdTimert = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, periodicDpdTimer, tvb, *plen,
                           sizeof(periodicDpdTimert), periodicDpdTimert);
      *plen += sizeof(periodicDpdTimert);
  }
}

static void
dissect_rf_set_thresholds_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statust;
  gint16 maxPerformanceTempt;
  gint16 minPerformanceTempt;
  gint16 maxOperatingTempt;
  gint16 minOperatingTempt;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  statust = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statust), statust);
  *plen += sizeof(statust);

  if(statust == 0)
  {
      maxPerformanceTempt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, maxPerformanceTemp, tvb, *plen,
                           sizeof(maxPerformanceTempt), maxPerformanceTempt);
      *plen += sizeof(maxPerformanceTempt);

      minPerformanceTempt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, minPerformanceTemp, tvb, *plen,
                           sizeof(minPerformanceTempt), minPerformanceTempt);
      *plen += sizeof(minPerformanceTempt);

      maxOperatingTempt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, maxOperatingTemp, tvb, *plen,
                           sizeof(maxOperatingTempt), maxOperatingTempt);
      *plen += sizeof(maxOperatingTempt);

      minOperatingTempt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, minOperatingTemp, tvb, *plen,
                           sizeof(minOperatingTempt), minOperatingTempt);
      *plen += sizeof(minOperatingTempt);
  }
}

static void
dissect_rf_tx_power_accuracy_thres_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statust;
  gint32 maxTxPowerTolerancet;
  gint32 minTxPowerTolerancet;

  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  statust = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statust), statust);
  *plen += sizeof(statust);

  if(statust == 0)
  {
      maxTxPowerTolerancet = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, maxTxPowerTolerance, tvb, *plen,
                           sizeof(maxTxPowerTolerancet), maxTxPowerTolerancet);
      *plen += sizeof(maxTxPowerTolerancet);

      minTxPowerTolerancet = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, minTxPowerTolerance, tvb, *plen,
                           sizeof(minTxPowerTolerancet), minTxPowerTolerancet);
      *plen += sizeof(minTxPowerTolerancet);
  }
}

static void
dissect_rf_cal_trgr_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_get_aclr_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 statust;
  guint32 aclrReqIdxt;
  guint32 nCCt;
  guint16 pathIdt;
  gint32 aclrlt;
  gint32 aclrut;
  guint32 numCarriert;
  guint8 sizePerIteration = 0;
  proto_tree* rfapi_sdk_msg_dsc = NULL;
  proto_item* ti1;
  proto_tree* rfapi_sdk_msg_dsc20 = NULL;

  rfapi_sdk_msg_dsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statust = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapi_sdk_msg_dsc, status2, tvb, *plen, sizeof(statust), statust);
  *plen += sizeof(statust);
  if(statust == 0)
  {
      aclrReqIdxt = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc, aclrReqIdx, tvb, *plen,
                          sizeof(aclrReqIdxt), aclrReqIdxt);
      *plen += sizeof(aclrReqIdxt);
      pathIdt = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc, pathIdGetAclr, tvb, *plen,
                            sizeof(pathIdt), pathIdt);
      *plen += sizeof(pathIdt);
      nCCt = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapi_sdk_msg_dsc, nCCGetAclr, tvb, *plen, sizeof(nCCt),
                          nCCt);
      *plen += sizeof(nCCt);
      sizePerIteration = sizeof(aclrlt) + sizeof(aclrut);

      for(numCarriert = 0; numCarriert < nCCt; numCarriert++)
      {
          ti1 = proto_tree_add_protocol_format(rfapi_sdk_msg_dsc, proto_rfapi_sdk, tvb,
                                           *plen, sizePerIteration,"numCarrier[%d]",
                                            numCarriert);
          rfapi_sdk_msg_dsc20 = proto_item_add_subtree(ti1, ett_rfapi_sdk_msg_data_subtree2);

          aclrlt = sci_tvb_get_ntohl(tvb, *plen);
          proto_tree_add_int(rfapi_sdk_msg_dsc20, aclrLGetAclr, tvb, *plen,
                            sizeof(aclrlt), aclrlt);
          *plen += sizeof(aclrlt);

           aclrut = sci_tvb_get_ntohl(tvb, *plen);
           proto_tree_add_int(rfapi_sdk_msg_dsc20, aclrUGetAclr, tvb, *plen,
                             sizeof(aclrut), aclrut);
           *plen += sizeof(aclrut);
      }
  }
}

static void
dissect_rf_tx_power_backoff_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_nl_rxagc_ctrl_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32  statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;
  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
}

static void
dissect_rf_nl_get_conv_gs_rsp(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32   statust;
  guint8  numRxPathsNLConvgst;
  guint16  pathIdNLConvgst;
  guint8  gainIdxNLConvgst;

  guint16 numRxDevicesItr;
  guint16 packLen;

  proto_item* tiDevices;
  proto_tree* rfapiSdkMsgDsc = NULL;
  proto_tree* rfapiSdkMsgDsc1 = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);

  statust = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statust), statust);
  *plen += sizeof(statust);

  if (statust == RF_MSG_OK)
  {
    numRxPathsNLConvgst = tvb_get_guint8(tvb, *plen);
    proto_tree_add_uint(rfapiSdkMsgDsc, numRxPathsNLConvgs, tvb, *plen,
                        sizeof(numRxPathsNLConvgst), numRxPathsNLConvgst);
    *plen += sizeof(numRxPathsNLConvgst);

    packLen = sizeof(pathIdNLConvgst) + sizeof(gainIdxNLConvgst);
    for(numRxDevicesItr = 0; numRxDevicesItr < numRxPathsNLConvgst; numRxDevicesItr++)
    {
      tiDevices = proto_tree_add_protocol_format(rfapiSdkMsgDsc,proto_rfapi_sdk, tvb, *plen,
                                                 packLen, "RxPath[%d]", numRxDevicesItr);

      rfapiSdkMsgDsc1 = proto_item_add_subtree(tiDevices,
                                               ett_rfapi_sdk_msg_data_subtree1);

      pathIdNLConvgst = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc1, pathIdNLConvgs, tvb, *plen,
                          sizeof(pathIdNLConvgst), pathIdNLConvgst);
      *plen += sizeof(pathIdNLConvgst);

      gainIdxNLConvgst = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc1, gainIdxNLConvgs, tvb, *plen,
                          sizeof(gainIdxNLConvgst), gainIdxNLConvgst);
      *plen += sizeof(gainIdxNLConvgst);
    }
  }
}

static void
dissect_rf_get_tx_power_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 txReqIdxTemp;
  guint8 scsTemp;
  guint8 txPathIdTemp;
  guint16 sfnTemp;
  guint8 slotTemp;
  guint8 startSymbolTemp;
  guint8 numSymbolsTemp;
  gint16 tSSIdBFS10Temp;
  gint16 txPowerdBm10Temp;
  guint32 statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
  if(statusTemp == 0)
  {
      txReqIdxTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, txReqIdxTxPower, tvb, *plen,
                           sizeof(txReqIdxTemp), txReqIdxTemp);
      *plen += sizeof(txReqIdxTemp);
      scsTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, scsTxPower, tvb, *plen,
                          sizeof(scsTemp), scsTemp);
      *plen += sizeof(scsTemp);
      txPathIdTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, txPathIdTxPower, tvb, *plen,
                          sizeof(txPathIdTemp), txPathIdTemp);
      *plen += sizeof(txPathIdTemp);
      sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, sfnTxPower, tvb, *plen,
                          sizeof(sfnTemp), sfnTemp);
      *plen += sizeof(sfnTemp);
      slotTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, slotTxPower, tvb, *plen,
                          sizeof(slotTemp), slotTemp);
      *plen += sizeof(slotTemp);
      startSymbolTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, startSymbolTxPower, tvb, *plen,
                          sizeof(startSymbolTemp), startSymbolTemp);
      *plen += sizeof(startSymbolTemp);
      numSymbolsTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, numSymbolsTxPower, tvb, *plen,
                          sizeof(numSymbolsTemp), numSymbolsTemp);
      *plen += sizeof(numSymbolsTemp);
      tSSIdBFS10Temp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, tSSIdBFS10TxPower, tvb, *plen,
                         sizeof(tSSIdBFS10Temp), tSSIdBFS10Temp);
      *plen += sizeof(tSSIdBFS10Temp);
      txPowerdBm10Temp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, txPowerdBm10TxPower, tvb, *plen,
                         sizeof(txPowerdBm10Temp), txPowerdBm10Temp);
      *plen += sizeof(txPowerdBm10Temp);
  }
}

static void
dissect_rf_get_rl_ind(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree, guint32* plen)
{
  guint32 rlReqIdxTemp;
  guint8 txPathIdGetRlTemp;
  guint16 sfnTemp;
  guint8 slotTemp;
  gint32 vswrFwdRSSIRlTemp;
  gint32 vswrRevRSSIRlTemp;
  guint32 statusTemp;
  proto_tree* rfapiSdkMsgDsc = NULL;

  rfapiSdkMsgDsc = proto_item_add_subtree(tree, ett_rfapi_sdk_msg_header);
  statusTemp = sci_tvb_get_ntohl(tvb, *plen);
  proto_tree_add_uint(rfapiSdkMsgDsc, status2, tvb, *plen, sizeof(statusTemp), statusTemp);
  *plen += sizeof(statusTemp);
  if(statusTemp == 0)
  {
      rlReqIdxTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, rlReqIdx, tvb, *plen,
                           sizeof(rlReqIdxTemp), rlReqIdxTemp);
      *plen += sizeof(rlReqIdxTemp);
      txPathIdGetRlTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, txPathIdGetRl, tvb, *plen,
                          sizeof(txPathIdGetRlTemp), txPathIdGetRlTemp);
      *plen += sizeof(txPathIdGetRlTemp);
      vswrFwdRSSIRlTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, vswrFwdRSSIRl, tvb, *plen,
                         sizeof(vswrFwdRSSIRlTemp), vswrFwdRSSIRlTemp);
      *plen += sizeof(vswrFwdRSSIRlTemp);
      vswrRevRSSIRlTemp = sci_tvb_get_ntohl(tvb, *plen);
      proto_tree_add_int(rfapiSdkMsgDsc, vswrRevRSSIRl, tvb, *plen,
                         sizeof(vswrRevRSSIRlTemp), vswrRevRSSIRlTemp);
      *plen += sizeof(vswrRevRSSIRlTemp);
      sfnTemp = sci_tvb_get_ntohs(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, sfnGetRl, tvb, *plen,
                          sizeof(sfnTemp), sfnTemp);
      *plen += sizeof(sfnTemp);
      slotTemp = tvb_get_guint8(tvb, *plen);
      proto_tree_add_uint(rfapiSdkMsgDsc, slotGetRl, tvb, *plen,
                          sizeof(slotTemp), slotTemp);
      *plen += sizeof(slotTemp);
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
     case RF_GET_CAPABILITIES_RSP:
      dissect_rf_get_capabilities_rsp(tvb, pinfo, ti, plen);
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
    case RF_GET_TX_POWER_REQ:
      dissect_rf_get_tx_power_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TX_POWER_RSP:
      dissect_rf_get_tx_power_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TX_POWER_IND:
      dissect_rf_get_tx_power_ind(tvb, pinfo, ti, plen);
      break;
    case RF_GET_RL_REQ:
      dissect_rf_get_rl_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_RL_RSP:
      dissect_rf_get_rl_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_RL_IND:
      dissect_rf_get_rl_ind(tvb, pinfo, ti, plen);
      break;
    case RF_GET_ACLR_REQ:
      dissect_rf_get_aclr_req(tvb, pinfo, ti, plen);
      break;
    case RF_GET_ACLR_RSP:
      dissect_rf_get_aclr_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TEMPERATURE_RSP:
      dissect_rf_get_temperature_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_RFSW_INFO_RSP:
      dissect_rf_get_rfsw_info_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_GET_TECH_TYPE_RSP:
      dissect_rf_get_tech_type_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_ALARMS_IND:
      dissect_rf_alarm_ind(tvb, pinfo, ti, plen);
      break;
    case RF_SET_DPD_PARAMS_REQ:
      dissect_rf_set_dpd_params_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_DPD_PARAMS_RSP:
      dissect_rf_set_dpd_params_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_SET_THRESHOLDS_REQ:
      dissect_rf_set_thresholds_req(tvb, pinfo, ti, plen);
      break;
    case RF_SET_THRESHOLDS_RSP:
      dissect_rf_set_thresholds_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_TX_POWER_ACCURACY_THRESH_REQ:
      dissect_rf_tx_power_accuracy_thres_req(tvb, pinfo, ti, plen);
      break;
    case RF_TX_POWER_ACCURACY_THRESH_RSP:
      dissect_rf_tx_power_accuracy_thres_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_CAL_TRGR_REQ:
      dissect_rf_cal_trgr_req(tvb, pinfo, ti, plen);
      break;
    case RF_CAL_TRGR_RSP:
      dissect_rf_cal_trgr_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_REQ_V2:
      dissect_rf_config_req_v2(tvb, pinfo, ti, plen);
      break;
    case RF_CONFIG_RSP_V2:
      dissect_rf_config_rsp_v2(tvb, pinfo, ti, plen);
      break;
    case RF_TX_POWER_BACKOFF_REQ:
      dissect_rf_tx_power_backoff_req(tvb, pinfo, ti, plen);
      break;
    case RF_TX_POWER_BACKOFF_RSP:
      dissect_rf_tx_power_backoff_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_NL_RXAGC_CTRL_REQ:
      dissect_rf_nl_rxagc_ctrl_req(tvb, pinfo, ti, plen);
      break;
    case RF_NL_RXAGC_CTRL_RSP:
      dissect_rf_nl_rxagc_ctrl_rsp(tvb, pinfo, ti, plen);
      break;
    case RF_NL_GET_CONV_GS_RSP:
      dissect_rf_nl_get_conv_gs_rsp(tvb, pinfo, ti, plen);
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
