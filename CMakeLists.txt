
set(DISSECTOR_SRC
        bindissect.c
)

set(DISSECTOR_SRC_CPP
	binarylogXmlReader.cpp \
	binarylogWindowsHelper.cpp
)

set(PLUGIN_FILES
        plugin.c
        ${DISSECTOR_SRC}
	${DISSECTOR_SRC_CPP}
)

set(CLEAN_FILES
        ${PLUGIN_FILES}
)

if (WERROR)
        set_source_files_properties(
                ${CLEAN_FILES}
                PROPERTIES
                COMPILE_FLAGS -Werror
        )
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR})

register_dissector_files(plugin.c
        plugin
        ${DISSECTOR_SRC}
	${DISSECTOR_SRC_CPP}
)

add_library(binlog ${LINK_MODE_MODULE}
        ${PLUGIN_FILES}
)
set_target_properties(binlog PROPERTIES PREFIX "")
set_target_properties(binlog PROPERTIES LINK_FLAGS "${WS_LINK_FLAGS}")



install(TARGETS binlog
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION} NAMELINK_SKIP
        RUNTIME DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}/@CPACK_PACKAGE_NAME@/plugins/${CPACK_PACKAGE_VERSION}
)

