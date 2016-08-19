/*
binarylogXmlReader.cpp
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
#define WIN32
#define __STDC_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#include <cstring>
#include <sstream>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sys/types.h>
#include <dirent.h>
#include "binarylogXmlReader.hpp"

namespace BinDissector
{

    BinaryLogXmlReader::BinaryLogXmlReader(const std::string& xmlPath)
            :isGood_(true),
            xmlPath_(xmlPath),
            currLogId_(1)
    {
        if(getBinLogFilesFromDisk()<0)
        {
            isGood_ = false;
            return;
        }
        if(readBinLogFileAndLoadData()<0)
        {
            isGood_ = false;
            return;
        }
        logLevelStrValues_[0]="";
        logLevelStrValues_[1]="CRITICAL";
        logLevelStrValues_[2]="ERROR";
        logLevelStrValues_[3]="WARN";
        logLevelStrValues_[4]="NOTICE";
        logLevelStrValues_[5]="INFO";
        logLevelStrValues_[6]="DEBUG";
    }
    bool
    BinaryLogXmlReader::isGood(
                void) const
    {
            return isGood_;
    }
    void
    BinaryLogXmlReader::updateIsGood(bool val)
    {
        isGood_ = val;
        return;
    }


    int
    BinaryLogXmlReader::getBinLogFilesFromDisk(void)
    {
        DIR * binXmlFileDir;
        if(xmlPath_.empty())
        {
            fprintf(stderr,"Invalid xmlPath provided as input\n");
            return -1;
        }
        if ((binXmlFileDir = opendir (xmlPath_.c_str())) == NULL)
        {
            fprintf(stderr,"Error in opening directory %s ",xmlPath_.c_str());
            return -1;
        }

        struct dirent *binXmlFileEnt;
        while ((binXmlFileEnt = readdir (binXmlFileDir)) != NULL)
        {
            std::string binXmlFilename(binXmlFileEnt->d_name);
            size_t offset = binXmlFilename.find(".xml");
            if (offset == std::string::npos)
            {
                continue;
            }
            binLogFileList_.push_back(xmlPath_+binXmlFilename);
        }
        closedir (binXmlFileDir);
        if(binLogFileList_.empty())
        {
            fprintf(stderr,"Error no xml files found for binary logging in\
                    %s",xmlPath_.c_str());
            return -1;
        }
        return 0;
    }

    int
    BinaryLogXmlReader::readBinLogFileAndLoadData(void)
    {
        std::vector<std::string>::iterator fItr ;
        for(fItr = binLogFileList_.begin();fItr!=binLogFileList_.end();fItr++)
        {
            std::string curFile = *fItr;
            xmlDoc *binDoc = NULL;
            xmlNode *binLogRoot = NULL;
            binDoc = xmlReadFile(curFile.c_str(), NULL, 0);
            if (binDoc == NULL)
            {
                fprintf(stderr,"Error parsing file :%s",curFile.c_str());
                return -1;
            }

            binLogRoot = xmlDocGetRootElement(binDoc);
            uint16_t subModId=0;
            LogData lData;
            if(parseBinLogXml(binLogRoot,subModId,lData)<0)
            {
                fprintf(stderr,"Error parseBinLogXml failed for :%s",
                    curFile.c_str());
                return -1;
            }
            logDetails_[subModId]=lData;
            currLogId_=1;
            xmlFreeDoc(binDoc);
            xmlCleanupParser();
        }
        return 0;
    }


    int
    BinaryLogXmlReader::parseBinLogXml(
            xmlNode * binLogRoot)
    {
        xmlNode *currNode = NULL;

        for (currNode = binLogRoot; (currNode != NULL) ; currNode = currNode->next)
        {
            if(currNode!= NULL && currNode->children != NULL)
            {
                if(parseBinLogXml(currNode->children)<0)
                {
                fprintf(stderr,"Error in parseBinLogXml\n");
                return -1;
                }
            }
        }
        return 0;
    }


    int
    BinaryLogXmlReader::parseBinLogXml(
            xmlNode * binLogRoot,
            uint16_t& subModId,
            LogData& lData)
    {
        xmlNode *currNode = NULL;
        for (currNode = binLogRoot; (currNode != NULL) ; currNode = currNode->next)
        {
            if (currNode->type == XML_ELEMENT_NODE)
            {
                if (xmlStrcmp(currNode->name, (const xmlChar *)loggingSubSystemTag.c_str())==0)
                {
                    if(parseLoggingSubsystemNode(currNode,subModId)<0)
                    {
                        fprintf(stderr,"Error in parseLoggingSubsystem");
                        return -1;
                    }
                }
                if (xmlStrcmp(currNode->name, (const xmlChar *)logIdTag.c_str())==0)
                {
                    if(parseLogIdNode(currNode,subModId,lData)<0)
                    {
                        fprintf(stderr,"Error in parseLogId");
                        return -1;
                    }
                }
            }
            if(currNode!= NULL && currNode->children != NULL)
            {
                if(parseBinLogXml(currNode->children,subModId,lData)<0)
                {
                    fprintf(stderr,"Error in parseBinLogXml\n");
                    return -1;
                }
            }
        }
        return 0;
    }


    int
    BinaryLogXmlReader::parseLoggingSubsystemNode(
            xmlNodePtr& subsystemNode,uint16_t& subModId)
    {
        xmlElementPtr currElem(reinterpret_cast<xmlElementPtr>(subsystemNode));

        std::string subsystemName;
        std::string subsystemId;
        std::string moduleName;
        std::string moduleId;

        if (currElem->attributes)
        {
            for (xmlAttributePtr currAttr(currElem->attributes);
                    currAttr != 0;
                    currAttr = reinterpret_cast<xmlAttributePtr>(
                        currAttr->next))
            {
                xmlChar* value(xmlGetProp(subsystemNode,
                            currAttr->name));
                if (value)
                {
                    if (xmlStrcmp(currAttr->name,(const xmlChar *)subsystemTag.c_str())==0)
                    {
                        subsystemName = (char*)value;
                    }
                    if (xmlStrcmp(currAttr->name,(const xmlChar *)subsystemIdTag.c_str())==0)
                    {
                        subsystemId = (char*)value;
                    }
                    if (xmlStrcmp(currAttr->name, (const xmlChar *)moduleTag.c_str())==0)
                    {
                        moduleName = (char*)value;
                    }
                    if (xmlStrcmp(currAttr->name, (const xmlChar *)moduleidTag.c_str())==0)
                    {
                        moduleId = (char*)value;
                    }
                    xmlFree(value);
                }
            }
        }
        if(subsystemName.empty() || subsystemId.empty() || moduleName.empty()|| moduleId.empty())
        {
            fprintf(stderr,"Mandatory params empty");
            return -1;
        }
        uint16_t sId = atoi(subsystemId.c_str());
        uint16_t mId = atoi(moduleId.c_str());
        subModId= 0 ; //sId<<8|mId;

        return 0;
    }

    int
    BinaryLogXmlReader::parseLogIdNode(
            xmlNodePtr& logIdNode,
            const uint16_t& subsystemModId,
            LogData &lData)
    {
        xmlElementPtr currElem(reinterpret_cast<xmlElementPtr>(logIdNode));

        std::string logName;
        std::string logString;
        std::string catName;
        std::string idName;
        uint32_t logId = 0;

        if (currElem->attributes)
        {
            for (xmlAttributePtr currAttr(currElem->attributes);
                    currAttr != 0;
                    currAttr = reinterpret_cast<xmlAttributePtr>(
                        currAttr->next))
            {
                xmlChar* value(xmlGetProp(logIdNode,
                            currAttr->name));
                if (value)
                {
                    if (xmlStrcmp(currAttr->name, (const xmlChar *)logNameTag.c_str())==0)
                    {
                        logName= (char*)value;
                    }
                    if (xmlStrcmp(currAttr->name, (const xmlChar *)logStringTag.c_str())==0)
                    {
                        logString= (char*)value;
                    }
                    if (xmlStrcmp(currAttr->name, (const xmlChar *)logCategoryTag.c_str())==0)
                    {
                        catName= (char*)value;
                    }
                    if(xmlStrcmp(currAttr->name, (const xmlChar *)logId_IdTag.c_str())==0)
                    {
                        idName= (char*)value;
                    }
                    xmlFree(value);
                }
            }
        }
        else
        {
            fprintf(stderr,"No attributes found on LogId node");
            return -1;
        }
        if(logName.empty()|| logString.empty() ||catName.empty() ||idName.empty())
        {
            fprintf(stderr,"Mandatory params in the LogId node missing");
            return -1;
        }
        LogDetails curLogDetails;
        curLogDetails.logString = logString;
        populateHfParams(idx, (const char*)(curLogDetails.logString.c_str()), MAX_LOG_DIS_STR_LEN,
            "lte_L2_bin_intf.", DEFAULT_ABBREV1_LEN, "log_message", DEFAULT_ABBREV2_LEN,
            ftnone , basenone);

        logId = atoi(idName.c_str());
        curLogDetails.hfIdx = idx;
        curLogDetails.catName = catName;
        //logId is 32 bits structure but only 16bits will be copied
        curLogDetails.logId=logId;
        curLogDetails.num_typeu32 = 0;
        curLogDetails.num_typestr = 0;
        curLogDetails.num_typeu8 = 0;
        numhf += 1;
        idx += 1;

        xmlNode *currNode = logIdNode->children;
        for (currNode = logIdNode->children; currNode; currNode = currNode->next)
        {
            if(parseParamNode(currNode,curLogDetails)<0)
            {
                fprintf(stderr,"Error in parseParamNode");
                return -1;
            }
        }
        lData[curLogDetails.logId]=curLogDetails;
        currLogId_++;
        return 0;
    }
    int
    BinaryLogXmlReader::parseParamNode(
            xmlNodePtr& paramNode,
            LogDetails& lDetails)
    {
        xmlElementPtr  currElem(reinterpret_cast<xmlElementPtr>(paramNode));

        if (currElem->attributes)
        {
            std::string typeTag;
            std::string nameList;
            for (xmlAttributePtr currAttr(currElem->attributes);
                    currAttr != 0;
                    currAttr = reinterpret_cast<xmlAttributePtr>(
                        currAttr->next))
            {
                xmlChar* value(xmlGetProp(paramNode,
                            currAttr->name));
                if(xmlStrcmp(currAttr->name,(const xmlChar*)"type")==0)
                {
                    typeTag = (char*)value;
                }
                if(xmlStrcmp(currAttr->name,(const xmlChar*)"nameList")==0)
                {
                    nameList = (char*)value;
                }
                xmlFree(value);

            }
            char *splitStr;
            char *savePtr;
            if(typeTag == Uint32_tag)
            {
                char *origIntStr = (char*)nameList.c_str();
                while((splitStr = strtok_s(origIntStr, ",", &savePtr)))
                {
                    lDetails.intParams.push_back(splitStr);
                    origIntStr = NULL;

                    populateHfParams(idx, (const char*)splitStr, MAX_LOG_DIS_STR_LEN,
                        "lte_L2_bin_intf.", DEFAULT_ABBREV1_LEN, "log_message", DEFAULT_ABBREV2_LEN,
                        ftint32 , basehexdec);
                    lDetails.intfields[lDetails.num_typeu32] = idx;
                    lDetails.num_typeu32 += 1;

                    idx += 1;
                    numhf += 1;
                }
            }
            else if(typeTag == string_tag)
            {
                char *origStr = (char*)nameList.c_str();
                while((splitStr = strtok_s(origStr, ",", &savePtr)))
                {
                    lDetails.strParams.push_back(splitStr);
                    origStr = NULL;
                    populateHfParams(idx, (const char*)splitStr, MAX_LOG_DIS_STR_LEN,
                        "lte_L2_bin_intf.", DEFAULT_ABBREV1_LEN, "log_message", DEFAULT_ABBREV2_LEN,
                        ftstr , basenone);
                    lDetails.strfields[lDetails.num_typestr] = idx;
                    lDetails.num_typestr += 1;

                    idx += 1;
                    numhf += 1;
                }
            }
            else if(typeTag == Uint8_tag)
            {
                lDetails.intParams.push_back("cellId");
                populateHfParams(idx, "cellId", MAX_LOG_DIS_STR_LEN,
                    "lte_L2_bin_intf.", DEFAULT_ABBREV1_LEN, "log_message", DEFAULT_ABBREV2_LEN,
                    ftint8 , basehexdec);
                lDetails.num_typeu8 += 1;
                idx += 1;
                numhf += 1;
            }
        }
        return 0;
    }
    bool
    BinaryLogXmlReader::getLogDetailsForLogId(
        uint32_t logId, char *log_str, int len,
        uint16_t* hfidx, uint16_t* intfields, uint16_t* floatfields,
        uint16_t* strfields)
    {
        uint16_t  subsystemModId = logId >> 16 ;
        uint16_t lId = logId & 0xFFFF;


        std::map<uint16_t,LogData>::iterator mItr  =
            logDetails_.find(subsystemModId);
        if (mItr != logDetails_.end())
        {
            LogData& lRef = mItr->second;
            LogData::iterator lItr = lRef.find(lId);
            if(lItr != lRef.end())
            {
                LogDetails& lDetails = lItr->second;
                strncpy(log_str, lDetails.logString.c_str(), len);
                *hfidx = lDetails.hfIdx;

                memcpy(intfields, lDetails.intfields,
                    sizeof(uint16_t)* lDetails.num_typeu32);
                memcpy(floatfields, lDetails.floatfields,
                    sizeof(uint16_t)* MAX_LOG_FLOAT_VALUES);
                memcpy(strfields, lDetails.strfields,
                    sizeof(uint16_t)* lDetails.num_typestr);
                return true;
            }
        }
        return false;
    }

}
BinDissector::BinaryLogXmlReader * xmlReaderPtr_;

extern "C" bool WsToXmlReader(const char* xmlPath);
extern "C" bool WsToXmlReader(const char* xmlPath)
{
    xmlReaderPtr_ = new BinDissector::BinaryLogXmlReader(xmlPath);
    if (!xmlReaderPtr_->isGood())
    {
        xmlReaderPtr_->updateIsGood(false);
        return false;
    }
    return true;
}

extern "C" bool WsToXmlGetDetails(uint32_t logId, char* log_str,
    int len, uint16_t* hfidx, uint16_t* intfields,
    uint16_t* floatfields, uint16_t* strfields);
extern "C" bool WsToXmlGetDetails(uint32_t logId, char* log_str,
    int len, uint16_t* hfidx, uint16_t* intfields,
    uint16_t* floatfields, uint16_t* strfields)
{
    if(true == xmlReaderPtr_->getLogDetailsForLogId(logId, log_str, len, hfidx, intfields, floatfields, strfields) )
        return true;
    else
        return false;
}
