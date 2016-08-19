/*
binarylogXmlReader.hpp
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
#ifndef BINLOGREAD_HPP
#define BINLOGREAD_HPP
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

#define DEFAULT_ABBREV1_LEN 17
#define DEFAULT_ABBREV2_LEN 12

#include<stdint.h>

extern "C" int idx;
extern "C" int numhf;

extern "C" void populateHfParams(int idx, const char* name, int nameLen,
            const char* abbrev1, int abbrev1Len, const char* abbrev2, int abbrev2Len,
            enum ftenum type, int display);

FILE* fptr;
#include <iostream>
#include <map>
#include <string>
#include <vector>
#include <string.h>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlmemory.h>
extern "C" enum ftenum ftnone;
extern "C" enum ftenum ftint32;
extern "C" enum ftenum ftstr;
extern "C" enum ftenum ftint8;
extern "C" enum field_display_e basenone;
extern "C" enum field_display_e basehexdec;

namespace BinDissector
{
    typedef struct
    {
        uint16_t logId;
        uint16_t hfIdx;
        uint16_t num_typeu32;
        uint16_t num_typestr;
        uint16_t num_typeu8;
        uint16_t intfields[MAX_LOG_INT_VALUES];
        uint16_t floatfields[MAX_LOG_FLOAT_VALUES];
        uint16_t strfields[MAX_LOG_STR_VALUES];
        std::string logName;
        std::string catName;
        std::string logString;
        std::vector<std::string> intParams;
        std::vector<std::string> strParams;
    }LogDetails;

    typedef std::map<uint16_t,LogDetails> LogData;

    //Below are xmlTags that will be looked up during parsing
    const std::string loggingSubSystemTag="LoggingSubSystem";
    const std::string logIdTag="LogId";
    const std::string subsystemTag="subsystem";
    const std::string subsystemIdTag="subsystemId";
    const std::string moduleTag="module";
    const std::string moduleidTag="moduleid";
    const std::string logNameTag="name";
    const std::string logStringTag="logString";
    const std::string logCategoryTag="category";
    const std::string logId_IdTag="id";
    const std::string Uint8_tag = "Uint8_t";
    const std::string Int8_tag = "Int8_t";
    const std::string Uint16_tag ="Uint16_t";
    const std::string Int16_tag ="Int16_t";
    const std::string Uint32_tag ="Uint32_t";
    const std::string Int32_tag ="Int32_t";
    const std::string Uint64_tag ="Uint64_t";
    const std::string Int64_tag ="Int64_t";
    const std::string string_tag ="string";


    #define BINLOG_MAX_LOG_INT_VALUES 5
    #define BINLOG_MAX_LOG_UCHAR_VALUES 4
    #define BINLOG_MAX_LOG_STR_LEN 14
    #define BINLOG_MAX_LOG_STR_VALUES 2

    typedef struct BinLogReaderParamValuesT {
        uint32_t  logId;
        uint32_t  logLevel;
        uint32_t  timestampSec;
        uint32_t  timestampUsec;
        uint32_t  globalTick;
        uint32_t  intValues[BINLOG_MAX_LOG_INT_VALUES];
        uint8_t   ucharValues[BINLOG_MAX_LOG_UCHAR_VALUES];
        char   strValues[BINLOG_MAX_LOG_STR_VALUES][BINLOG_MAX_LOG_STR_LEN];
    } BinLogReaderParamValues;
    class BinaryLogXmlReader
    {

        public:
            BinaryLogXmlReader(const std::string& xmlPath);

            int
            getBinLogFilesFromDisk(void);

            int
            parseBinLogXml(
                    xmlNode * binLogRoot,
                    uint16_t& subModId,
                    LogData&
                    lData);

            int
            parseBinLogXml(
                    xmlNode * binLogRoot);

            int
            readBinLogFileAndLoadData(void);

            int
            parseLoggingSubsystemNode(
                        xmlNodePtr& subsystemNode,
                        uint16_t& subModId);

            int
            parseCategoryNode(
                    xmlNodePtr& categoryNode,
                    const uint16_t& subModId);

            int
            parseLogIdNode(
                    xmlNodePtr& logIdNode,
                    const uint16_t& subModId,
                    LogData& lData);

            int
            parseParamNode(
                    xmlNodePtr& paramNode,
                    LogDetails &lDetails);

            bool
            getLogDetailsForLogId(
                    uint32_t logId, char *log_str, int len,
                    uint16_t* hfidx, uint16_t* intfields, uint16_t* floatfields,
                    uint16_t* strfields);

            bool isGood(void) const;
            void
            updateIsGood(bool val);

        private:
            bool isGood_;
            std::string xmlPath_;
            std::vector<std::string> binLogFileList_;
            std::map<uint16_t,LogData> logDetails_;
            std::map<uint16_t,std::string> logLevelStrValues_;

            /// Log ids are constructed as follows:
            ///
            ///  0 1 2  3 4 5 6 7  8 9 0 1 2 3 4 5
            /// +------+----------+----------------+
            /// |      subsystem  |       module   |
            /// +-----------------+----------------+
            /// |                  id              |
            /// +------+----------+----------------+
            /// currLogId is used to maintain current log id of a module
            /// for incrementing as and when LogId tag is obtained
            uint16_t currLogId_;
    };

}
#endif
