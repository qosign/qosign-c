set(QOSIGN_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")

if(CONFIG_QOSIGN_BUILD_TESTS)
    set(MAIN_SRCS
        "test_runner.c"
        "${QOSIGN_ROOT}/test_p0.c"
        "${QOSIGN_ROOT}/test_p1.c"
        "${QOSIGN_ROOT}/test_p2.c"
        "${QOSIGN_ROOT}/test_p3.c"
        "${QOSIGN_ROOT}/test_p4.c"
    )
else()
    set(MAIN_SRCS "main.c")
endif()

idf_component_register(
    SRCS ${MAIN_SRCS}
    INCLUDE_DIRS "."
    REQUIRES qosign
)

if(CONFIG_QOSIGN_BUILD_TESTS)
    set_source_files_properties("${QOSIGN_ROOT}/test_p0.c" PROPERTIES COMPILE_DEFINITIONS "main=test_p0_main")
    set_source_files_properties("${QOSIGN_ROOT}/test_p1.c" PROPERTIES COMPILE_DEFINITIONS "main=test_p1_main")
    set_source_files_properties("${QOSIGN_ROOT}/test_p2.c" PROPERTIES COMPILE_DEFINITIONS "main=test_p2_main")
    set_source_files_properties("${QOSIGN_ROOT}/test_p3.c" PROPERTIES COMPILE_DEFINITIONS "main=test_p3_main")
    set_source_files_properties("${QOSIGN_ROOT}/test_p4.c" PROPERTIES COMPILE_DEFINITIONS "main=test_p4_main")
endif()
