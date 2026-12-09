cmake_minimum_required(VERSION 3.21)
project(YellowLayerWindows LANGUAGES C CXX RC)

if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
   NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
    message(FATAL_ERROR "Build with Visual Studio targeting Windows x64.")
endif()

set(AWG_VENDOR_DIR "" CACHE PATH "Directory containing the extracted AmneziaWG x64 binaries")
foreach(file amneziawg.exe awg.exe wintun.dll)
    if(NOT EXISTS "${AWG_VENDOR_DIR}/${file}")
        message(FATAL_ERROR "Missing ${file} in AWG_VENDOR_DIR. Run build.ps1 to prepare the dependencies.")
    endif()
endforeach()
configure_file(resources/client.rc.in client.rc @ONLY)
set_property(SOURCE "${CMAKE_CURRENT_BINARY_DIR}/client.rc" APPEND PROPERTY OBJECT_DEPENDS
    "${AWG_VENDOR_DIR}/amneziawg.exe"
    "${AWG_VENDOR_DIR}/awg.exe"
    "${AWG_VENDOR_DIR}/wintun.dll"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/client.manifest"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/assets/geoip-v4.bin"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/assets/flags.png"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/assets/earth.png"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/assets/orbit.ico"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/fontawesome/fa-solid-900.ttf"
    "${CMAKE_CURRENT_SOURCE_DIR}/resources/resource_ids.h")

add_library(yl_protocol STATIC src/vpn/protocol.cpp ../src/aead.c ../src/bundle.c
    ../src/crypto.c ../nathole/sigproto.c ../protocols/amneziawg/awg_params.c)
set(IMGUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/imgui")
add_library(dear_imgui STATIC
    ${IMGUI_DIR}/imgui.cpp ${IMGUI_DIR}/imgui_draw.cpp ${IMGUI_DIR}/imgui_widgets.cpp ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/misc/cpp/imgui_stdlib.cpp ${IMGUI_DIR}/backends/imgui_impl_win32.cpp ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp)
target_include_directories(dear_imgui PUBLIC ${IMGUI_DIR} ${IMGUI_DIR}/backends)
add_executable(YellowLayer WIN32
    src/app/main.cpp
    src/app/application.cpp
    src/render/renderer.cpp
    src/storage/profile_store.cpp
    src/ui/client_actions.cpp
    src/ui/client_view.cpp
    src/ui/globe.cpp
    src/vpn/connection.cpp
    src/vpn/geolocation.cpp
    src/vpn/tunnel.cpp
    "${CMAKE_CURRENT_BINARY_DIR}/client.rc")
target_include_directories(YellowLayer PRIVATE resources)
target_link_options(YellowLayer PRIVATE /MANIFEST:NO)
target_link_libraries(YellowLayer PRIVATE yl_protocol advapi32 shell32 ole32 uuid windowsapp crypt32 dear_imgui shlwapi d3d11 dxgi d3dcompiler dwmapi windowscodecs)
set_property(TARGET dear_imgui yl_protocol YellowLayer PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

target_include_directories(yl_protocol PUBLIC src .. ../src)
target_compile_definitions(yl_protocol PUBLIC UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00)
target_compile_features(yl_protocol PRIVATE c_std_11 PUBLIC cxx_std_20)
target_link_libraries(yl_protocol PUBLIC ws2_32 bcrypt iphlpapi)
foreach(target yl_protocol YellowLayer)
    target_compile_options(${target} PRIVATE "$<$<COMPILE_LANGUAGE:C,CXX>:/W4;/utf-8>")
endforeach()

# Exercises signaling on Windows without creating an adapter or changing routes.
add_executable(yl_negotiate EXCLUDE_FROM_ALL tests/negotiate.cpp)
target_compile_options(yl_negotiate PRIVATE /W4 /utf-8)
set_property(TARGET yl_negotiate PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_link_libraries(yl_negotiate PRIVATE yl_protocol)
