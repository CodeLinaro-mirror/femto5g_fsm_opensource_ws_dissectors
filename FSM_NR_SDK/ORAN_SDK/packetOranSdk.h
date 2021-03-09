
/* packetOraniSdk.h
 * Copyright (c) 2020 The Linux Foundation. All rights reserved.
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

#ifndef ORAN_SDK_H
#define ORAN_SDK_H

#define PROTO_TAG_ORAN_SDK  "ORAN_SDK"
#define ORU_TYPE            (0x03)
#define L1_TYPE             (0x00)

/* 0 for big endian. Non zero value little endian */
#define BIG_ENDIAN          0

/*********************************
    *  MAC-PHY Interface message
    *  types
*********************************/

typedef enum
{
    // U Plane Message
    E_CPRI_U_PLANE             = 0x00,
    // C Plane Message
    E_CPRI_C_PLANE             = 0x02,
    // M Plane Messages
    ORAN_E_PNF_CAPABILITY_REQ  = 0x300,
    ORAN_E_PNF_CAPABILITY_RSP  = 0x301,
    ORAN_E_PNF_CONFIG_REQ      = 0x302,
    ORAN_E_PNF_CONFIG_RSP      = 0x303,
    ORAN_E_PNF_START_REQ       = 0x304,
    ORAN_E_PNF_START_RSP       = 0x305,
    ORAN_E_PNF_STOP_REQ        = 0x306,
    ORAN_E_PNF_STOP_RSP        = 0x307,
    ORAN_E_PHY_CAPABILITY_REQ  = 0x310,
    ORAN_E_PHY_CAPABILITY_RSP  = 0x311,
    ORAN_E_PHY_CONFIG_REQ      = 0x312,
    ORAN_E_PHY_CONFIG_RSP      = 0x313,
    ORAN_E_PHY_START_REQ       = 0x314,
    ORAN_E_PHY_START_RSP       = 0x315,
    ORAN_E_PHY_STOP_REQ        = 0x316,
    ORAN_E_PHY_STOP_RSP        = 0x317,
    ORAN_E_PHY_GET_STATS_REQ   = 0x320,
    ORAN_E_PHY_GET_STATS_RESP  = 0x321,
    // Sync Slot Message
    ORAN_E_SYNC_SLOT_REQ       = 0x342,
} ORAN_E_MSG_TYPE;

typedef enum
{
    C_PLANE_MESSAGE_DATA             = 0,
    C_EXTENSION_DATA                 = 1,
    U_PLANE_HEADER_DATA              = 2,
    IQ_SAMPLE_DATA                   = 3,
} MESSAGE_TYPE;

/* Cplane section types supported according to ORAN spec */
typedef enum
{
    ORAN_SECTION_TYPE_0             = 0,
    ORAN_SECTION_TYPE_1             = 1,
    ORAN_SECTION_TYPE_3             = 3,
} ORAN_SECTION_TYPE;

typedef enum
{
    ORAN_E_BEAMFORMING_TYPE_FREQUENCY = 0,
    ORAN_E_BEAMFORMING_TYPE_TIME      = 1,
    ORAN_E_BEAMFORMING_TYPE_HYBRID    = 2,
}BEAMFORMING_TYPE;

/* Tags for re-config req */
#define ORAN_E_PHY_INTERFACE_CONFIG_TAG     0x51
#define ORAN_E_PHY_IQ_SAMPLE_CONFIG_TAG     0x52
#define ORAN_E_PHY_TX_ENDPOINT_CONFIG_TAG   0x53
#define ORAN_E_PHY_RX_ENDPOINT_CONFIG_TAG   0x54

/* For Static TDD */
#define ORAN_MAX_SUPPORTED_CONFIGURATION    (2)


/* ORAN Message Header strings */
static const value_string oran_msg_header_string[] =
{
    // C Plane message
    {E_CPRI_C_PLANE, "E_CPRI_C_PLANE"},
    // U Plane message
    {E_CPRI_U_PLANE, "E_CPRI_U_PLANE"},
    // M Plane Messages
    {ORAN_E_PNF_CAPABILITY_REQ, "ORAN_E_PNF_CAPABILITY_REQ"},
    {ORAN_E_PNF_CAPABILITY_RSP, "ORAN_E_PNF_CAPABILITY_RSP"},
    {ORAN_E_PNF_CONFIG_REQ, "ORAN_E_PNF_CONFIG_REQ"},
    {ORAN_E_PNF_CONFIG_RSP, "ORAN_E_PNF_CONFIG_RSP"},
    {ORAN_E_PNF_START_REQ, "ORAN_E_PNF_START_REQ"},
    {ORAN_E_PNF_START_RSP, "ORAN_E_PNF_START_RSP"},
    {ORAN_E_PNF_STOP_REQ, "ORAN_E_PNF_STOP_REQ"},
    {ORAN_E_PNF_STOP_RSP, "ORAN_E_PNF_STOP_RSP"},
    {ORAN_E_PHY_CAPABILITY_REQ, "ORAN_E_PHY_CAPABILITY_REQ"},
    {ORAN_E_PHY_CAPABILITY_RSP, "ORAN_E_PHY_CAPABILITY_RSP"},
    {ORAN_E_PHY_CONFIG_REQ, "ORAN_E_PHY_CONFIG_REQ"},
    {ORAN_E_PHY_CONFIG_RSP, "ORAN_E_PHY_CONFIG_RSP"},
    {ORAN_E_PHY_START_REQ, "ORAN_E_PHY_START_REQ"},
    {ORAN_E_PHY_START_RSP, "ORAN_E_PHY_START_RSP"},
    {ORAN_E_PHY_STOP_REQ, "ORAN_E_PHY_STOP_REQ"},
    {ORAN_E_PHY_STOP_RSP, "ORAN_E_PHY_STOP_RSP"},
    {ORAN_E_PHY_GET_STATS_REQ, "ORAN_E_PHY_GET_STATS_REQ"},
    {ORAN_E_PHY_GET_STATS_RESP, "ORAN_E_PHY_GET_STATS_RESP"},
    { 0, NULL }
};

/* Wireshark ID of the SDK protocol */
static int proto_oran_sdk = -1;

/* These are the handles of our sub-dissectors */
static dissector_handle_t oran_sdk_handle;

#if BIG_ENDIAN
 #define oran_tvb_get_ntohs tvb_get_ntohs
 #define oran_tvb_get_ntoh24 tvb_get_ntoh24
 #define oran_tvb_get_ntohl tvb_get_ntohl
 #define oran_tvb_get_ntoh40 tvb_get_ntoh40
 #define oran_tvb_get_ntoh48 tvb_get_ntoh48
 #define oran_tvb_get_ntoh56 tvb_get_ntoh56
 #define oran_tvb_get_ntoh64 tvb_get_ntoh64

#else
 #define oran_tvb_get_ntohs tvb_get_letohs
 #define oran_tvb_get_ntoh24 tvb_get_letoh24
 #define oran_tvb_get_ntohl tvb_get_letohl
 #define oran_tvb_get_ntoh40 tvb_get_letoh40
 #define oran_tvb_get_ntoh48 tvb_get_letoh48
 #define oran_tvb_get_ntoh56 tvb_get_letoh56
 #define oran_tvb_get_ntoh64 tvb_get_letoh64

#endif
static void dissect_oran_sdk(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree);

/* Dropdown option for selecting iq bitwidth */
static gint global_oran_sdk_iq_bitwidth_val = 8;
/* enum_val_t is wireshark inbuilt type */
static const enum_val_t global_oran_sdk_iq_bitwidth_enum[] =
{
    { "16", "16", 16},
    { "8", "8", 8},
    { "9", "9", 9},
    { NULL, NULL, 0},
};

// C and U Plane message
static gint ecpriVersion = -1;
static gint ecpriReserved = -1;
static gint ecpriConcatenation = -1;
static gint ecpriMessage = -1;
static gint ecpriPayload = -1;
static gint ecpriRtPcid = -1;
static gint sequenceid = -1;
static gint e_bit = -1;
static gint subSequenceid = -1;
static gint dataDirection = -1;
static gint payloadVersion = -1;
static gint filterIndex = -1;
static gint frameId = -1;
static gint subframeId = -1;
static gint slotID = -1;
static gint startSymbolid = -1;
static gint numberOfsections = -1;
static gint sectionType = -1;
static gint udCompHdr = -1;
static gint sectionID = -1;
static gint rb = -1;
static gint symInc = -1;
static gint startPrbc = -1;
static gint numPrbc = -1;
static gint reMask = -1;
static gint numSymbol = -1;
static gint ef = -1;
static gint beamId = -1;
static gint reserved = -1;
static gint dump_value = -1;
static gint extType = -1;
static gint extLen = -1;
static gint timeOffset = -1;
static gint slotid = -1;
static gint symbolid = -1;
static gint startPrbu = -1;
static gint numPrbu = -1;
static gint udCompParam = -1;
static gint iSample_1byte = -1;
static gint qSample_1byte = -1;
static gint iSample_2bytes = -1;
static gint qSample_2bytes = -1;
static gint message_id = -1;

// M Plane Messages
static gint msgId = -1;
static gint segmentNum = -1;
static gint flag = -1;
static gint sequenceNum = -1;
static gint numPhy = -1;
static gint timestamp = -1;
static gint errorCode = -1;
static gint numTlv = -1;
static gint pdu = -1;
static gint cpType = -1;
static gint nFrameStructures = -1;
static gint supportedFrameStructures = -1;
static gint protocol = -1;
static gint ecpriConcatenationSupport = -1;
static gint protocolVersion = -1;
static gint mPlaneSupportedVersion = -1;
static gint cusPlaneSupportedVersion = -1;
static gint scsConfigType = -1;
static gint ruCategory = -1;
static gint iqBitwidth = -1;
static gint compressionType = -1;
static gint compressionFormatId = -1;
static gint fsOffset = -1;
static gint nSupportedReferenceLevel = -1;
static gint min = -1;
static gint max = -1;
static gint Split7xOption = -1;
static gint nBand = -1;
static gint codebookConfigurationNg = -1;
static gint codebookConfigurationN1 = -1;
static gint codebookConfigurationN2 = -1;
static gint compresionMethodId = -1;
static gint refGain = -1;
static gint frameStructure = -1;
static gint nPrbPerScs = -1;
static gint scs = -1;
static gint lowLevelEndPointId = -1;
static gint nUlFFTSamplingOffset = -1;
static gint nonTimeManagedDelayEnabled = -1;
static gint nTxCarrier = -1;
static gint carrierId = -1;
static gint duplexScheme = -1;
static gint nRxCarrier = -1;
static gint bandNumber = -1;
static gint nTxEndpoints = -1;
static gint cpLength = -1;
static gint cpLengthOther = -1;
static gint numberOfPrb = -1;
static gint oDUPortBitmask = -1;
static gint bandSectorBitmask = -1;
static gint ccidBitmask = -1;
static gint ruPortBitmask = -1;
static gint eAxCId = -1;
static gint nRxEndpoints = -1;
static gint ulFFTSamplingOffset = -1;
static gint downlinkSfnOffset = -1;
static gint maxEcpriMsgSize = -1;
static gint maxEcpriMsgSizeFh = -1;
static gint offsetToAbsoluteFrequencyCenter = -1;
static gint absoluteFrequencyCenter = -1;
static gint downlinkRadioFrameOffset = -1;
static gint nTaOffset = -1;
static gint centerOfChannelBandwidth = -1;
static gint channelBandwidth = -1;
static gint gain = -1;
static gint gainCorrection = -1;
static gint nScsDelayBandwidth = -1;
static gint rxMax = -1;
static gint ta4Max = -1;
static gint txMax = -1;
static gint t1aMaxUp = -1;
static gint t34Max = -1;
static gint t34Min = -1;
static gint t12Min = -1;
static gint t12Max = -1;
static gint elevationTiltGranularity = -1;
static gint azimuthTiltGranularity = -1;
static gint beamDomain = -1;
static gint minimumSupportedElevationTilt = -1;
static gint maximumSupportedElevationTilt = -1;
static gint minimumSupportedAzimuthTilt = -1;
static gint maximumSupportedAzimuthTilt = -1;
static gint ta3Min = -1;
static gint ta3Max = -1;
static gint t2aMinCpUl = -1;
static gint t2aMaxCpUl = -1;
static gint csf = -1;
static gint t2aMinUp = -1;
static gint t2aMaxUp = -1;
static gint t2aMinCpDl = -1;
static gint t2aMaxCpDl = -1;
static gint tcpAdvDl = -1;
static gint maxNumberOfBeamIds = -1;
static gint initialBeamId = -1;
static gint frequencyGranularity = -1;
static gint timeGranularity = -1;
static gint pnfPhyIndex = -1;
static gint tag = -1;
static gint length = -1;
static gint phyId = -1;
static gint numRows = -1;
static gint numColumns = -1;
static gint digBeamValReal = -1;
static gint digBeamValImag = -1;
static gint bandwidth = -1;
static gint supportedBandwidthDl = -1;
static gint supportedBandwidthUl = -1;
static gint msgLength = -1;
static gint largeMTUSupported = -1;
static gint mixedNumerologySupporte = -1;
static gint ruSupportedCategoryA = -1;
static gint ruSupportedCategoryB = -1;
static gint dataPathDelayDl = -1;
static gint dataPathDelayUl = -1;
static gint numberOfRuPorts = -1;
static gint numberOfSpatialStreams = -1;
static gint maxPowerPerPaAntenna = -1;
static gint minPowerPerPaAntenna = -1;
static gint fronthaulSplitOption = -1;
static gint dynamicCompressionSupported = -1;
static gint realtimeVariableBitWidthSupported = -1;
static gint nSupportedSectionTypes = -1;
static gint nCompresionMethod = -1;
static gint varBitWidthPerChannelSupported = -1;
static gint symincSupported = -1;
static gint energySavingByTransmissionBlanks = -1;
static gint dynamicTransportDelayManagementSupported = -1;
static gint nBandSupported = -1;
static gint maxNumComponentCarriers = -1;
static gint maxNumSectors = -1;
static gint nTxEndPoints = -1;
static gint nSectionTypeExtensions = -1;
static gint supportedSectionExtensions = -1;
static gint supportedFrameStructure = -1;
static gint supportedRefLevelId = -1;
static gint managedDelaySupport = -1;
static gint multipleNumerologySupported = -1;
static gint maxControlSectionsPerDataSection = -1;
static gint nRxEndPoints = -1;
static gint rtBfWeightsUpdateSupport = -1;
static gint beamformingType = -1;
static gint bfTroughAttributesSupported = -1;
static gint bfTroughUeChannelInfoSupported = -1;
static gint mixedNumerologySupported = -1;
static gint maxNumCarriersDl = -1;
static gint maxNumCarriersUl = -1;
static gint maxNumBands = -1;
static gint maxNumerologyChangeDuration = -1;
static gint maxSectionsPerSymbol = -1;
static gint maxSectionsPerSlot = -1;
static gint maxBeamsPerSymbol = -1;
static gint maxBeamsPerSlot = -1;
static gint maxPrbPerSymbol = -1;
static gint prbCapacityAllocationGranularity = -1;
static gint maxNumerologiesPerSymbol = -1;
static gint maxManagedDelayEndpoints = -1;
static gint maxNonManagedDelayEndpoints = -1;
static gint endPointId = -1;
static gint numberOfBeams = -1;
static gint runTimeTiltOffsetSupported = -1;
static gint maxSupportedFrequencyDl = -1;
static gint minSupportedFrequencyDl = -1;
static gint maxSupportedBandwidthDl = -1;
static gint maxCarrierBandwidthDl = -1;
static gint minCarrierBandwidthDl = -1;
static gint maxSupportedFrequencyUl = -1;
static gint minSupportedFrequencyUl = -1;
static gint maxSupportedBandwidthUl = -1;
static gint maxCarrierBandwidthUl = -1;
static gint minCarrierBandwidthUl = -1;
static gint maxPowerPerAntenna = -1;
static gint minPowerPerAntenna = -1;
static gint numEntries = -1;
static gint ett_msg_fragment = -1;
static gint ett_msg_fragments = -1;
static gint rxOnTime = -1;
static gint rxEarly = -1;
static gint rxLate = -1;
static gint rxPktDuplicate = -1;
static gint totalMsgRcvd = -1;
static gint uplaneButNoCplane = -1;
static gint resetRequest = -1;
static gint scheduledSfn = -1;
static gint scheduledSlot = -1;
static gint dropDueToUnsupportedSectionType = -1;
static gint dropDueToMalformedConcatenation = -1;
static gint targetSfn = -1;
static gint exponent = -1;
static gint tddUlDlConfigSupport = -1;
static gint tddUlDlConfigUpdateLeadingTime = -1;
static gint tddUlDlConfigInd = -1;
static gint numTddUlDlPatterns = -1;
static gint transmissionPeriodicity = -1;
static gint numDlSlots = -1;
static gint numDlSymbols = -1;
static gint numUlSlots = -1;
static gint numUlSymbols = -1;
static gint dlCplaneReceiveWindowDefinition = -1;
static gint ulCplaneReceiveWindowDefinition = -1;

/* These are the ids of the subtrees that we may be creating */
static gint ett_oran_sdk_msg_header = -1;
static gint ett_phy_header = -1;
static gint ett_oran_sdk_msg_phy = -1;
static gint ett_oran_sdk_msg_data = -1;
static gint ett_oran_sdk_msg_data_subtree1 = -1;
static gint ett_oran_sdk_msg_data_subtree2 = -1;
static gint ett_oran_sdk_msg_data_subtree3 = -1;
static gint ett_oran_sdk_msg_data_subtree4 = -1;
static gint ett_oran_sdk_msg_data_subtree5 = -1;
static gint ett_oran_sdk_msg_data_subtree6 = -1;
static gint ett_oran_sdk_msg_data_subtree7 = -1;
static gint ett_oran_sdk_msg_data_subtree8 = -1;
static gint ett_oran_sdk_msg_data_subtree9 = -1;

#endif
