/*===========================================================================
binarylogDisplay.hpp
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
#ifndef BINLOG_DISPLAY_HPP
#define BINLOG_DISPLAY_HPP

#include <iostream>
#include <map>
#include <string>
#include <vector>
#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlmemory.h>

namespace Qct
{
    typedef std::map<std::string,std::string> EnumDisplayFields;
    typedef std::map<std::string,EnumDisplayFields> EnumDisplayData;

    const std::string binDispEnumTag="enum";
    const std::string nameTag="name";

    class BinaryLogDisplayFormatter
    {
        public:

            BinaryLogDisplayFormatter();

            bool
            isGood(void) const;

            int
            getDisplay(
                const std::string& dFormat,
                const std::string& currValue,
                std::string& displayValue) const;

           int
           readDisplayXml(
                const std::vector<std::string>& dFileList);

        private:

            int
            parseDisplayXml(
                    xmlNode * binLogRoot);


            int
            parseEnumNodes(
                    xmlNodePtr& enumNode);

            int
            parseEnumNodeData(
                xmlNodePtr& enumNode,
                EnumDisplayFields& tmpFields);

            bool isGood_;
            EnumDisplayData dispData_;
    };

}
#endif
