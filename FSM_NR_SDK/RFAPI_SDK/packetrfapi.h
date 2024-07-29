/* packetrfapi.h
* Copyright (c) 2019-2020 The Linux Foundation. All rights reserved.
+ ​​​​Copyright (c) 2023-2024 Qualcomm Innovation Center, Inc. All rights reserved.​
* This program is free software; you can redistribute it and/or
* modify it under the terms of the GNU General Public License
* as published by the Free Software Foundation; version 2
* of the License only
*
* This program is distributed in the hope that it will be useful,
* but WITHOUT ANY WARRANTY; without even the implied warranty of
* MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
* GNU General Public License for more details.
*/
#define ENDIANESS  LITTLE_ENDIAN
#define PROTO_TAG_rfapi_sdk     "RFAPI_SDK"
#if ENDIANESS == BIG_ENDIAN
#define htons(A) (A)
#define htonl(A) (A)
#define ntohs(A) (A)
#define ntohl(A) (A)
#define SIZE_OF_DATA_PER_SLOT 4
#define SIZE_OF_DATA_PER_Path 62
#define SIZE_OF_COMMON_MSG_HEADER 11
#elif ENDIANESS == LITTLE_ENDIAN
#define htons(A) ((((unsigned short)(A) & 0xff00) >> 8) | \
                         (((unsigned short)(A) & 0x00ff) << 8))
#define htonl(A) ((((unsigned long)(A) & 0xff000000) >> 24) | \
                         (((unsigned long)(A) & 0x00ff0000) >> 8)  | \
                         (((unsigned long)(A) & 0x0000ff00) << 8)  | \
                         (((unsigned long)(A) & 0x000000ff) << 24))
#define ntohs  htons
#define ntohl  htonl
#else
#error: "Must define one of BIG_ENDIAN or LITTLE_ENDIAN"
#endif
#define ntohll(x) (((_int64)(ntohl((int)((x << 32) >> 32))) << 32) | (unsigned int)ntohl(((int)(x >> 32))))
#define htonll(x) ntohll(x)
#define NUM_BITS_FOR_SYSTEM_FRAME     10
#define NUM_BITS_FOR_SUBFRAME          6
#define START_BIT_FOR_SYSTEM_FRAME     1
#define START_BIT_FOR_SUBFRAME        11
#define PARAM_IS_BROKEN                1
#define SECOND_HALF_PACKET_BITS        8
#define SET_ITERATORS_GET_WBRSSI_IND   3
#define NUM_SYMBOLS_PER_SLOT          14
#define NUM_PARAMS_GET_WBRSSI          8
#define NUM_BANDWIDTHS_41              1
#define NUM_BANDWIDTHS_78              9
#define MAX_NUM_TX_PATHS               4
#define MAX_SENSOR_ON_SDR              4
#define NUM_CARRIERS                   4

typedef enum
{
  RF_START_REQ             = 0x0001,
  RF_START_RSP             = 0x0002,
  RF_STOP_REQ              = 0x0003,
  RF_STOP_RSP              = 0x0004,
  RF_CONFIG_REQ            = 0x0005,
  RF_CONFIG_RSP            = 0x0006,
  RF_ENABLE_REQ            = 0x0007,
  RF_ENABLE_RSP            = 0x0008,
  RF_DISABLE_REQ           = 0x0009,
  RF_DISABLE_RSP           = 0x000a,
  RF_SET_TX_POWER_REQ      = 0x000b,
  RF_SET_TX_POWER_RSP      = 0x000c,
  RF_GET_CAPABILITIES_REQ  = 0x000d,
  RF_GET_CAPABILITIES_RSP  = 0x000e,
  RF_RXAGC_CTRL_REQ        = 0x000f,
  RF_RXAGC_CTRL_RSP        = 0x0010,
  RF_GET_WBRSSI_REQ        = 0x0011,
  RF_GET_WBRSSI_RSP        = 0x0012,
  RF_GET_WBRSSI_IND        = 0x0013,
  RF_GET_TX_POWER_REQ      = 0x0014,
  RF_GET_TX_POWER_RSP      = 0x0015,
  RF_GET_TX_POWER_IND      = 0x0016,
  RF_GET_TSSI_REQ          = 0x0017,
  RF_GET_TSSI_RSP          = 0x0018,
  RF_GET_TSSI_IND          = 0x0019,
  RF_GET_TEMPERATURE_REQ   = 0x001A,
  RF_GET_TEMPERATURE_RSP   = 0x001B,
  RF_ALARMS_IND            = 0x001C,
  RF_SET_THRESHOLDS_REQ    = 0x001D,
  RF_SET_THRESHOLDS_RSP    = 0x001E,
  RF_SET_DPD_PARAMS_REQ    = 0x001F,
  RF_SET_DPD_PARAMS_RSP    = 0x0020,
  RF_TX_POWER_ACCURACY_THRESH_REQ    = 0x0021,
  RF_TX_POWER_ACCURACY_THRESH_RSP    = 0x0022,
  RF_CAL_TRGR_REQ          = 0x0023,
  RF_CAL_TRGR_RSP          = 0x0024,
  RF_CONFIG_REQ_V2         = 0x0025,
  RF_CONFIG_RSP_V2         = 0x0026,
  RF_GET_RL_REQ            = 0x0027,
  RF_GET_RL_RSP            = 0x0028,
  RF_GET_RL_IND            = 0x0029,
  RF_GET_RFSW_INFO_REQ     = 0x002A,
  RF_GET_RFSW_INFO_RSP     = 0x002B,
  RF_GET_ACLR_REQ          = 0x002C,
  RF_GET_ACLR_RSP          = 0x002D,
  RF_GET_TECH_TYPE_REQ     = 0x002E,
  RF_GET_TECH_TYPE_RSP     = 0x002F,
  RF_TX_POWER_BACKOFF_REQ  = 0x0030,
  RF_TX_POWER_BACKOFF_RSP  = 0x0031,
  RF_NL_RXAGC_CTRL_REQ     = 0x0032,
  RF_NL_RXAGC_CTRL_RSP     = 0x0033,
  RF_NL_GET_CONV_GS_REQ    = 0x0034,
  RF_NL_GET_CONV_GS_RSP    = 0x0035,
  RF_READ_REG_REQ          = 0x0036,
  RF_READ_REG_RSP          = 0x0037,
  RF_WRITE_REG_REQ         = 0x0038,
  RF_WRITE_REG_RSP         = 0x0039,
} RFAPI_E_MSG_TYPE;

typedef enum RfApiStatusCodes
{
  RF_MSG_OK                  = 0x0000,
  RF_ERR_NOT_SUPPORTED       = 0x0001,
  RF_ERR_INVALID_MSG         = 0x0002,
  RF_ERR_INVALID_PARAM       = 0x0003,
  RF_ERR_NO_INIT             = 0x0004,
  RF_ERR_DATA_ACCESS         = 0x0005,
  RF_ERR_CARR_CONFIGURED     = 0x0006,
  RF_ERR_CARR_NOT_CONFIGURED = 0x0007,
  RF_ERR_CARR_ENABLED        = 0x0008,
  RF_ERR_CARR_DISABLED       = 0x0009,
  RF_ERR_INTERNAL_FAULT      = 0x000A,
  RF_ERR_NULL_POINTER        = 0x000B,
  RF_ERR_BAND_NOT_SUPPORTED  = 0x000C,
  RF_ERR_PATH_NOT_SUPPORTED  = 0x000D,
  RF_ERR_FREQ_NOT_SUPPORTED  = 0x000E,
  RF_ERR_EXECTIME_LATE       = 0x000F,
  RF_ERR_TIMEOUT             = 0x0010,
  RF_ERR_INVALID_REQ         = 0x0011,
  RF_ERR_INVALID_CONFIG      = 0x0012,
  RF_ERR_TXMEAS_BUSY         = 0x0013,
  RF_ERR_GS_NOT_CONVERGED    = 0x0014,
  RF_ERR_LAST,
}RfApiStatusCodes_t;

typedef enum
{
  NO_PARAM,
  FIRST_PARAM,
  SECOND_PARAM,
  THIRD_PARAM,
  FOURTH_PARAM,
  FIFTH_PARAM,
  SIXTH_PARAM,
  SEVENTH_PARAM,
  EIGHTH_PARAM,
} RFAPI_PARAM_LOCATION;

static const value_string rfapi_scs_freq_string[] = {
  { 1 , "15kHz"},
  { 2 , "30kHz"},
  { 3 , "60kHz"},
  { 4 , "120kHz"},
  { 5 , "240kHz"},
};

static const value_string rfapi_scs_freq_string_rssi[] = {
  { 0 , "15kHz"},
  { 1 , "30kHz"},
  { 2 , "60kHz"},
  { 3 , "120kHz"},
  { 4 , "240kHz"},
};


static const value_string rfapi_status_string[] = {
  {0x0000 , "RF_MSG_OK"},
  {0x0001 , "RF_ERR_NOT_SUPPORTED"},
  {0x0002 , "RF_ERR_INVALID_MSG"},
  {0x0003 , "RF_ERR_INVALID_PARAM"},
  {0x0004 , "RF_ERR_NO_INIT"},
  {0x0005 , "RF_ERR_DATA_ACCESS"},
  {0x0006 , "RF_ERR_CARR_CONFIGURED"},
  {0x0007 , "RF_ERR_CARR_NOT_CONFIGURED"},
  {0x0008 , "RF_ERR_CARR_ENABLED"},
  {0x0009 , "RF_ERR_CARR_DISABLED"},
  {0x000A , "RF_ERR_INTERNAL_FAULT"},
  {0x000B , "RF_ERR_NULL_POINTER"},
  {0x000C , "RF_ERR_BAND_NOT_SUPPORTED"},
  {0x000D , "RF_ERR_PATH_NOT_SUPPORTED"},
  {0x000E , "RF_ERR_FREQ_NOT_SUPPORTED"},
  {0x000F , "RF_ERR_EXECTIME_LATE"},
  {0x00010 , "RF_ERR_TIMEOUT"},
  {0x00011 , "RF_ERR_INVALID_REQ"},
  {0x00012 , "RF_ERR_INVALID_CONFIG"},
  {0x00013 , "RF_ERR_TXMEAS_BUSY"},
  {0x00014 , "RF_ERR_SEND_MSG"},
  {0x00015 , "RF_ERR_REQ_IN_PROGRESS"},
  {0x00016 , "RF_ERR_FREQ_CLASHING"},
  {0x00017 , "RF_ERR_HW_FAULT"},
  {0x00018 , "RF_ERR_CAL_BUSY"},
  {0x00019 , "RF_ERR_MEAS_FAILED"},
  {0x0001A , "RF_ERR_RB_FILL_FAILED"},
  {0x0001B , "RF_ERR_READ_NV_FAILURE"},
  {0x0001C , "RF_ERR_CAL_DATA_NOT_PRESENT"},
  {0x0001D , "RF_ERR_GS_NOT_CONVERGED"},
  {0x0001E , "RF_ERR_LAST"},
};

static const value_string rfapi_msg_header_string[] = {
  { RF_START_REQ, "RF_START_REQ"},
  { RF_STOP_RSP, "RF_STOP_RSP"},
  { RF_START_RSP, "RF_START_RSP"},
  { RF_ENABLE_REQ, "RF_ENABLE_REQ"},
  { RF_DISABLE_REQ, "RF_DISABLE_REQ"},
  { RF_CONFIG_REQ, "RF_CONFIG_REQ"},
  { RF_STOP_REQ, "RF_STOP_REQ"},
  { RF_CONFIG_RSP, "RF_CONFIG_RSP"},
  { RF_DISABLE_RSP, "RF_DISABLE_RSP"},
  { RF_ENABLE_RSP, "RF_ENABLE_RSP"},
  { RF_SET_TX_POWER_REQ, "RF_SET_TX_POWER_REQ"},
  { RF_SET_TX_POWER_RSP, "RF_SET_TX_POWER_RSP"},
  { RF_GET_CAPABILITIES_REQ, "RF_GET_CAPABILITIES_REQ"},
  { RF_GET_CAPABILITIES_RSP, "RF_GET_CAPABILITIES_RSP"},
  { RF_RXAGC_CTRL_REQ, "RF_RXAGC_CTRL_REQ"},
  { RF_RXAGC_CTRL_RSP, "RF_RXAGC_CTRL_RSP"},
  { RF_GET_WBRSSI_REQ, "RF_GET_WBRSSI_REQ" },
  { RF_GET_WBRSSI_RSP, "RF_GET_WBRSSI_RSP" },
  { RF_GET_WBRSSI_IND, "RF_GET_WBRSSI_IND" },
  { RF_GET_TX_POWER_REQ, "RF_GET_TX_POWER_REQ" },
  { RF_GET_TX_POWER_RSP, "RF_GET_TX_POWER_RSP" },
  { RF_GET_TX_POWER_IND, "RF_GET_TX_POWER_IND" },
  { RF_ALARMS_IND, "RF_ALARMS_IND"},
  { RF_GET_TEMPERATURE_REQ, "RF_GET_TEMPERATURE_REQ"},
  { RF_GET_TEMPERATURE_RSP, "RF_GET_TEMPERATURE_RSP"},
  { RF_SET_THRESHOLDS_REQ, "RF_SET_THRESHOLDS_REQ"},
  { RF_SET_THRESHOLDS_RSP, "RF_SET_THRESHOLDS_RSP"},
  { RF_SET_DPD_PARAMS_REQ, "RF_SET_DPD_PARAMS_REQ"},
  { RF_SET_DPD_PARAMS_RSP, "RF_SET_DPD_PARAMS_RSP"},
  { RF_TX_POWER_ACCURACY_THRESH_REQ, "RF_TX_POWER_ACCURACY_THRESH_REQ"},
  { RF_TX_POWER_ACCURACY_THRESH_RSP, "RF_TX_POWER_ACCURACY_THRESH_RSP"},
  { RF_CAL_TRGR_REQ, "RF_CAL_TRGR_REQ"},
  { RF_CAL_TRGR_RSP, "RF_CAL_TRGR_RSP"},
  { RF_CONFIG_REQ_V2, "RF_CONFIG_REQ_V2"},
  { RF_CONFIG_RSP_V2, "RF_CONFIG_RSP_V2"},
  { RF_GET_RL_REQ, "RF_GET_RL_REQ"},
  { RF_GET_RL_RSP, "RF_GET_RL_RSP"},
  { RF_GET_RL_IND, "RF_GET_RL_IND"},
  { RF_GET_RFSW_INFO_REQ, "RF_GET_RFSW_INFO_REQ"},
  { RF_GET_RFSW_INFO_RSP, "RF_GET_RFSW_INFO_RSP"},
  { RF_GET_ACLR_REQ, "RF_GET_ACLR_REQ"},
  { RF_GET_ACLR_RSP, "RF_GET_ACLR_RSP"},
  { RF_GET_TECH_TYPE_REQ, "RF_GET_TECH_TYPE_REQ"},
  { RF_GET_TECH_TYPE_RSP, "RF_GET_TECH_TYPE_RSP"},
  { RF_TX_POWER_BACKOFF_REQ, "RF_TX_POWER_BACKOFF_REQ"},
  { RF_TX_POWER_BACKOFF_RSP, "RF_TX_POWER_BACKOFF_RSP"},
  { RF_NL_RXAGC_CTRL_REQ, "RF_NL_RXAGC_CTRL_REQ"},
  { RF_NL_RXAGC_CTRL_RSP, "RF_NL_RXAGC_CTRL_RSP"},
  { RF_NL_GET_CONV_GS_REQ, "RF_NL_GET_CONV_GS_REQ"},
  { RF_NL_GET_CONV_GS_RSP, "RF_NL_GET_CONV_GS_RSP"},
  { RF_READ_REG_REQ, "RF_READ_REG_REQ"},
  { RF_READ_REG_RSP, "RF_READ_REG_RSP"},
  { RF_WRITE_REG_REQ, "RF_WRITE_REG_REQ"},
  { RF_WRITE_REG_RSP, "RF_WRITE_REG_RSP"},
  { 0, NULL },
};

static const value_string rfapi_bandwidth_string[] = {
  { 0x00000001 , "1.4 Mhz"},
  { 0x00000002 , "3 Mhz"},
  { 0x00000004 , "5 Mhz"},
  { 0x00000008 , "10 Mhz"},
  { 0x00000010 , "15 Mhz"},
  { 0x00000020 , "20 Mhz"},
  { 0x00000040 , "25 Mhz"},
  { 0x00000080 , "30 Mhz"},
  { 0x00000100 , "40 Mhz"},
  { 0x00000200 , "50 Mhz"},
  { 0x00000400 , "60 Mhz"},
  { 0x00000800 , "70 Mhz"},
  { 0x00001000 , "80 Mhz"},
  { 0x00002000 , "90 Mhz"},
  { 0x00004000 , "100 Mhz"},
  { 0x00008000 , "200 Mhz"},
  { 0x00010000 , "400 Mhz"},
  { 0x00020000 , "800 Mhz"},
  { 0x00040000 , "1000 Mhz"},
};

static const value_string rfapi_duplex_mode_string[] = {
  { 0 , "RF_TECH_MODE_FDD"},
  { 1 , "RF_TECH_MODE_TDD"},
  { 2 , "RF_TECH_MODE_UNKNOWN"},
};

static gboolean global_rfapi_sdk_BIG_ENDIAN = FALSE;
static int proto_rfapi_sdk = -1;
static dissector_handle_t data_handle = NULL;
static dissector_handle_t rfapi_sdk_handle;

static void dissect_rfapi_sdk(tvbuff_t* tvb, packet_info* pinfo, proto_tree* tree);

static gint hf_rfapi_sdk_msg_header_type = -1;
static gint hf_rfapi_sdk_msg_header_len_ven = -1;
static gint hf_rfapi_sdk_msg_header_len_body = -1;
static gint hf_rfapi_sdk_msg_header_len_flag = -1;
static gint hf_rfapi_sdk_msg_header_len_sequence = -1;
static gint hf_rfapi_sdk_msg_header_len_timestamp = -1;

static gint  status2 = -1;
static gint  execnow = -1;
static gint  scs = -1;
static gint  slot1 = -1;
static gint  frame = -1;
static gint  systemframe = -1;
static gint  subframe = -1;
static gint  numTxPaths = -1;
static gint  pathId = -1;
static gint  txPowerDbm = -1;
static gint  numCarriers = -1;
static gint  numPathsPerCarrier = -1;
static gint  band = -1;
static gint  pathId1 = -1;
static gint  bandwidth1 = -1;
static gint  frequency1 = -1;
static gint  frequencyRx = -1;
static gint  frequencyTx = -1;
static gint  rxPathBitmask = -1;
static gint  txPathBitmask = -1;
static gint  carrierId = -1;
static gint  pathId2 = -1;
static gint  pathId3 = -1;
static gint  pathId4 = -1;
static gint  num_reg_read = -1;
static gint  reg_address = -1;
static gint  num_reg_write = -1;
static gint  reg_addr_write = -1;
static gint  reg_value_write = -1;
static gint  num_reg_read_rsp = -1;
static gint  reg_addr1 = -1;
static gint  reg_value1 = -1;
static gint  antBitmaskRxagc = -1;
static gint  enableRxagc = -1;
static gint  initialGainStateRxagc = -1;
static gint  criticalThresholdRxagc = -1;
static gint  upThresholdRxagc = -1;
static gint  downThresholdRxagc = -1;
static gint  numberOfSlotsRxagc = -1;
static gint  nominalStepRxagc = -1;
static gint  criticalStepRxagc = -1;
static gint  delayUsecRxagc = -1;
static gint  rssiIntegRxagc = -1;
static gint  wbrssiReqIdxWbrssi = -1;
static gint  scsWbrssi = -1;
static gint  sfnWbrssi = -1;
static gint  slotWbrssi = -1;
static gint  numRxPathsWbrssi = -1;
static gint  numSlotsWbrssi = -1;
static gint  dataValidWbrssi = -1;
static gint  rxPathIdWbrssi = -1;
static gint  symSfnWbrssi = -1;
static gint  symSlotWbrssi = -1;
static gint  symIdxWbrssi = -1;
static gint  lnaGainStateWbrssi = -1;
static gint  symbRSSIdBFSWbrssi = -1;
static gint  rxGaindBWbrssi = -1;
static gint  maxComponentCarriersCapabilities = -1;
static gint  numBandsCapabilities = -1;
static gint  bandCapabilities = -1;
static gint  numBandwidthsCapabilities = -1;
static gint  bandwidthsSupportedCapabilities = -1;
static gint  aclrViolationThresholdSet = -1;
static gint  aclrViolationThreshold = -1;
static gint  maxAclrIterSet = -1;
static gint  maxAclrIter = -1;
static gint  maxIterPerAclrSet = -1;
static gint  maxIterPerAclr = -1;
static gint  settlingTimeInSecSet = -1;
static gint  settlingTimeInSec = -1;
static gint  psampSet = -1;
static gint  centerBandNum = -1;
static gint  adjacentBandNum = -1;
static gint  numOfSegmentsACLR = -1;
static gint  transitionBandNum = -1;
static gint  txPathTemperature = -1;
static gint  sdrSensorNumTemperature = -1;
static gint  sdrTempTemperature = -1;
static gint  txTempTemperature = -1;
static gint  nvStaticVersionRfswInfo = -1;
static gint  nvAlgoCalStaticVersionRfswInfo = -1;
static gint  dpdNvKernelVersionRfswInfo = -1;
static gint  dpdNvNonKernelVersionRfswInfo = -1;
static gint  majorVersionRfswInfo = -1;
static gint  minorVersionRfswInfo = -1;
static gint  buildNumberRfswInfo = -1;
static gint  revisionRfswInfo = -1;
static gint  reservedRfswInfo = -1;
static gint  rfswMajorVerRfswInfo = -1;
static gint  rfswMinorVerRfswInfo = -1;
static gint  rfswPatchVerRfswInfo = -1;
static gint  jsonMajorVerRfswInfo = -1;
static gint  jsonMinorVerRfswInfo = -1;
static gint  chipVersionRfswInfo = -1;
static gint  wmssVersionRfswInfo = -1;
static gint  txReqIdxTxPower = -1;
static gint  scsTxPower = -1;
static gint  txPathIdTxPower = -1;
static gint  sfnTxPower = -1;
static gint  slotTxPower = -1;
static gint  startSymbolTxPower = -1;
static gint  numSymbolsTxPower = -1;
static gint  tSSIdBFS10TxPower = -1;
static gint  txPowerdBm10TxPower = -1;
static gint  moduleAlarmMaskAlarm = -1;
static gint  numPathAlarm = -1;
static gint  pathIdAlarm = -1;
static gint  alarmMaskAlarm = -1;
static gint  rxGainStateAlarm = -1;
static gint  temperatureAlarm = -1;
static gint  aclrlAlarm = -1;
static gint  aclruAlarm = -1;
static gint  measTxPowerAlarm = -1;
static gint  setTxPowerAlarm = -1;
static gint  dpdFailureAclrThreshold = -1;
static gint  dpdTrainingAclrThreshold = -1;
static gint  periodicDpdTimer = -1;
static gint  maxPerformanceTemp = -1;
static gint  minPerformanceTemp = -1;
static gint  maxOperatingTemp = -1;
static gint  minOperatingTemp = -1;
static gint  calIdTrgr = -1;
static gint  maxTxPowerTolerance = -1;
static gint  minTxPowerTolerance = -1;
static gint  rlReqIdx = -1;
static gint  txPathIdGetRl = -1;
static gint  vswrFwdRSSIRl = -1;
static gint  vswrRevRSSIRl = -1;
static gint  sfnGetRl = -1;
static gint  slotGetRl = -1;
static gint  aclrReqIdx = -1;
static gint  pathIdGetAclr = -1;
static gint  fetchTypeGetAclr = -1;
static gint  nCCGetAclr = -1;
static gint  aclrLGetAclr = -1;
static gint  aclrUGetAclr = -1;
static gint  nr5gTechTypeNvGetTechType = -1;
static gint  nr5gTechTypeHwGetTechType = -1;
static gint  backOffGaindBm100TxPowerBackoff = -1;
static gint  pathIdNLRxagc = -1;
static gint  gainIdxNLRxagc = -1;
static gint  forceGainNLRxagc = -1;
static gint  numRxPathsNLRxagc = -1;
static gint  pathIdNLConvgs = -1;
static gint  gainIdxNLConvgs = -1;
static gint  numRxPathsNLConvgs = -1;

static gint ett_rfapi_sdk_msg_header = -1;
static gint ett_rfapi_sdk_msg_phy = -1;
static gint ett_rfapi_sdk_msg_data = -1;
static gint ett_rfapi_sdk_msg_data_subtree1 = -1;
static gint ett_rfapi_sdk_msg_data_subtree2 = -1;
static gint ett_rfapi_sdk_msg_data_subtree3 = -1;
static gint ett_rfapi_sdk_msg_data_subtree4 = -1;
static gint ett_msg_fragment = -1;
static gint ett_msg_fragments = -1;

