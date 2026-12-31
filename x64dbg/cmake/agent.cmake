# AgentServer includes Winsock2 before Qt/Windows headers; compile it outside unity batches.
set_source_files_properties("${CMAKE_SOURCE_DIR}/src/gui/Src/Agent/AgentServer.cpp" PROPERTIES SKIP_UNITY_BUILD_INCLUSION ON)
