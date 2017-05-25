/*===========================================================================
binarylogDisplay.cpp
 Copyright (c) 2017, The Linux Foundation. All rights reserved.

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
===========================================================================*/
#include "binarylogDisplay.hpp"
namespace Qct
{
    BinaryLogDisplayFormatter::BinaryLogDisplayFormatter():
        isGood_(false)
    {
    }
    int
    BinaryLogDisplayFormatter::getDisplay(
                const std::string& dFormat,
                const std::string& currValue,
                std::string& displayValue) const
    {
        if(!isGood_)
        {
            fprintf(stderr,"BinaryLogDisplayFormatter not initialized correctly\n");
            displayValue = currValue;
            return -1;
        }

        EnumDisplayData::const_iterator dItr  = dispData_.find(dFormat);
        if(dItr != dispData_.end())
        {
            EnumDisplayFields dFields = dItr->second;
            EnumDisplayFields::const_iterator fieldItr = dFields.find(currValue);
            if(fieldItr != dFields.end())
            {
                displayValue = fieldItr->second;
                return 0;
            }
        }
        else
        {
            fprintf(stderr,"Displayformat %s not found\n",dFormat.c_str());
            displayValue = currValue;
        }
        return -1;
    }

    bool
    BinaryLogDisplayFormatter::isGood() const
    {
        return isGood_;
    }

    int BinaryLogDisplayFormatter::readDisplayXml(
            const std::vector<std::string>& dFileList)
    {
        std::vector<std::string>::const_iterator fItr;
        for(fItr = dFileList.begin();fItr!=dFileList.end();fItr++)
        {
            std::string curFile = *fItr;
            xmlDoc *binDoc = NULL;
            xmlNode *dispBinLogRoot= NULL;
            binDoc = xmlReadFile(curFile.c_str(), NULL, 0);
            if (binDoc == NULL)
            {
                fprintf(stderr,"Error parsing file :%s",curFile.c_str());
                return -1;
            }
            dispBinLogRoot = xmlDocGetRootElement(binDoc);
            if(parseDisplayXml(dispBinLogRoot)<0)
            {
                fprintf(stderr,"Error parseDisplayXml failed for :%s",curFile.c_str());
                xmlFreeDoc(binDoc);
                xmlCleanupParser();
                return -1;
            }
            xmlFreeDoc(binDoc);
            xmlCleanupParser();
        }
        isGood_ = true;
        return 0;
    }

    int
    BinaryLogDisplayFormatter::parseDisplayXml(
            xmlNode * dispBinLogRoot)
    {
        xmlNode *currNode = NULL;
        for (currNode = dispBinLogRoot; currNode; currNode = currNode->next)
        {
            if (currNode->type == XML_ELEMENT_NODE)
            {
                if (xmlStrcmp(currNode->name, (const xmlChar *)binDispEnumTag.c_str())==0)
                {
                    if(parseEnumNodes(currNode)<0)
                    {
                        fprintf(stderr,"Error in parseEnumNodes");
                        return -1;
                    }
                }
            }
            if(parseDisplayXml(currNode->children)<0)
            {
                fprintf(stderr,"Error in parseDisplayXml");
                return -1;
            }
        }
        return 0;
    }
    int
    BinaryLogDisplayFormatter::parseEnumNodes(
                    xmlNodePtr& enumNode)
    {

        xmlElementPtr currElem(reinterpret_cast<xmlElementPtr>(enumNode));
        std::string binDispEnum;
        if (currElem->attributes)
        {
            for (xmlAttributePtr currAttr(currElem->attributes);
                    currAttr != 0;
                    currAttr = reinterpret_cast<xmlAttributePtr>(
                        currAttr->next))
            {
                xmlChar* value(xmlGetProp(enumNode,
                            currAttr->name));
                if (value)
                {
                    if (xmlStrcmp(currAttr->name, (const xmlChar *)nameTag.c_str())==0)
                    {
                        binDispEnum = reinterpret_cast<const char*>(value);
                    }
                    xmlFree(value);
                }
            }
        }
        else
        {
            fprintf(stderr,"No attributes found on enum node\n");
            return -1;
        }
        if(binDispEnum.empty())
        {
            fprintf(stderr,"Mandatory params in the Enum node missing\n");
            return -1;
        }
        xmlNode *currNode = enumNode->children;
        EnumDisplayFields tmpFields;
        for (currNode = enumNode->children; currNode; currNode = currNode->next)
        {
            if(parseEnumNodeData(currNode,tmpFields)<0)
            {
                fprintf(stderr,"Error in parseEnumNodes\n");
                return -1;
            }
        }
        dispData_[binDispEnum]=tmpFields;
        return 0;
    }
    int
    BinaryLogDisplayFormatter::parseEnumNodeData(
            xmlNodePtr& enumNode,
            EnumDisplayFields& tmpFields)
    {
        xmlElementPtr  currElem(reinterpret_cast<xmlElementPtr>(enumNode));

        if (currElem->attributes)
        {
            std::string val;
            std::string text;
            std::string strSize;
            std::string displayFormat;
            for (xmlAttributePtr currAttr(currElem->attributes);
                    currAttr != 0;
                    currAttr = reinterpret_cast<xmlAttributePtr>(
                        currAttr->next))
            {
                xmlChar* value(xmlGetProp(enumNode,
                            currAttr->name));
                if(xmlStrcmp(currAttr->name,(const xmlChar*)"value")==0)
                {
                    val = reinterpret_cast<const char*>(value);
                }
                if(xmlStrcmp(currAttr->name,(const xmlChar*)"text")==0)
                {
                    text = reinterpret_cast<const char*>(value);
                }
                xmlFree(value);
            }
            if(!val.empty() && !text.empty())
            {
                tmpFields[val] = text;
            }
        }
        return 0;
    }
}
