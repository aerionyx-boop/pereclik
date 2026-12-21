cmake_minimum_required(VERSION 3.21)
project(CourseMessenger LANGUAGES CXX)

option(LINEA_CLIENT_ONLY "Build only the desktop client" OFF)
option(LINEA_SERVER_ONLY "Build only the HTTPS server" OFF)

if(LINEA_CLIENT_ONLY AND LINEA_SERVER_ONLY)
    message(FATAL_ERROR "Choose at most one of LINEA_CLIENT_ONLY and LINEA_SERVER_ONLY.")
endif()

include(CTest)
find_package(Qt6 6.11.3 REQUIRED COMPONENTS Core Network)
if(NOT LINEA_CLIENT_ONLY AND Qt6_VERSION VERSION_EQUAL "6.12.0")
    message(FATAL_ERROR "Use Qt 6.11.3 or Qt 6.12.1 or later for the Qt HTTP security fixes.")
endif()

if(MSVC)
    add_compile_options(/utf-8)
endif()

if(NOT LINEA_CLIENT_ONLY)
    find_package(Qt6 6.11.3 REQUIRED COMPONENTS HttpServer)
    find_package(PostgreSQL REQUIRED)

    qt_add_executable(linea-server
        server/main.cpp
        server/chat_server.cpp
        server/web_pages.cpp
        server/storage.cpp
        server/database.cpp
        server/legacy_storage.cpp
        server/accounts.cpp
        server/messages.cpp
    )
    target_compile_features(linea-server PRIVATE cxx_std_17)
    target_link_libraries(linea-server PRIVATE Qt6::HttpServer Qt6::Network PostgreSQL::PostgreSQL)

    set_source_files_properties(src/qt-chat.css PROPERTIES QT_RESOURCE_ALIAS style.css)
    set_source_files_properties(src/web-auth.js PROPERTIES QT_RESOURCE_ALIAS auth.js)
    set_source_files_properties(src/web-e2ee.mjs PROPERTIES QT_RESOURCE_ALIAS web-e2ee.mjs)
    set_source_files_properties(public/vendor/sodium.mjs PROPERTIES QT_RESOURCE_ALIAS sodium.mjs)
    qt_add_resources(linea-server "web_style" PREFIX "/" FILES src/qt-chat.css)
    qt_add_resources(linea-server "web_auth" PREFIX "/" FILES src/web-auth.js)
    qt_add_resources(linea-server "web_encryption" PREFIX "/" FILES src/web-e2ee.mjs public/vendor/sodium.mjs)
endif()

if(NOT LINEA_SERVER_ONLY OR BUILD_TESTING)
    find_path(SODIUM_INCLUDE_DIR NAMES sodium.h REQUIRED)
    find_library(SODIUM_LIBRARY NAMES sodium libsodium REQUIRED)
    add_library(LineaCrypto STATIC desktop/qt/e2ee.cpp)
    target_compile_features(LineaCrypto PUBLIC cxx_std_17)
    target_include_directories(LineaCrypto PUBLIC desktop/qt PRIVATE "${SODIUM_INCLUDE_DIR}")
    target_link_libraries(LineaCrypto PUBLIC Qt6::Core PRIVATE "${SODIUM_LIBRARY}")
    target_compile_definitions(LineaCrypto PRIVATE SODIUM_STATIC)
    if(WIN32)
        target_link_libraries(LineaCrypto PRIVATE advapi32 bcrypt)
    endif()
endif()

if(NOT LINEA_SERVER_ONLY)
    find_package(Qt6 6.11.3 REQUIRED COMPONENTS Widgets)

    if(NOT LINEA_CLIENT_ONLY)
        qt_add_executable(course-messenger WIN32 MACOSX_BUNDLE desktop/qt/main.cpp desktop/qt/history.cpp desktop/qt/protocol.cpp)
        target_compile_features(course-messenger PRIVATE cxx_std_17)
        target_link_libraries(course-messenger PRIVATE Qt6::Widgets Qt6::Network)
    endif()

    qt_add_executable(Linea WIN32 MACOSX_BUNDLE desktop/qt/linea.cpp desktop/qt/session_store.cpp)
    target_compile_features(Linea PRIVATE cxx_std_17)
    target_link_libraries(Linea PRIVATE LineaCrypto Qt6::Widgets Qt6::Network)
    set_target_properties(Linea PROPERTIES MACOSX_BUNDLE_BUNDLE_NAME "Переклик")
    if(APPLE)
        target_link_libraries(Linea PRIVATE "-framework Security" "-framework CoreFoundation")
        if(NOT CMAKE_GENERATOR STREQUAL "Xcode")
            add_custom_command(TARGET Linea POST_BUILD
                COMMAND /usr/bin/codesign --force --sign - "$<TARGET_BUNDLE_DIR:Linea>"
                VERBATIM)
        endif()
        set(LINEA_LOCAL_CA "" CACHE FILEPATH "Public CA for the local server")
        if(LINEA_LOCAL_CA)
            if(NOT EXISTS "${LINEA_LOCAL_CA}")
                message(FATAL_ERROR "LINEA_LOCAL_CA must point to a public PEM certificate.")
            endif()
            set_source_files_properties("${LINEA_LOCAL_CA}" PROPERTIES QT_RESOURCE_ALIAS local-ca.pem)
            qt_add_resources(Linea "local_linea_trust" PREFIX "/linea" FILES "${LINEA_LOCAL_CA}")
        endif()
    elseif(WIN32)
        set_target_properties(Linea PROPERTIES OUTPUT_NAME "Pereklik")
        target_link_libraries(Linea PRIVATE advapi32)
    endif()
endif()

if(BUILD_TESTING)
    add_executable(linea-encryption-test tests/e2ee.cpp)
    target_link_libraries(linea-encryption-test PRIVATE LineaCrypto)
    add_test(NAME linea-encryption COMMAND linea-encryption-test)
    find_program(NODE_EXECUTABLE node)
    if(NODE_EXECUTABLE)
        add_test(NAME pereklik-web-crypto
            COMMAND "${NODE_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/web_crypto.mjs"
                "$<TARGET_FILE:linea-encryption-test>")
    endif()

    if(TARGET linea-server)
        find_package(Qt6 6.11.3 REQUIRED COMPONENTS Test)
        qt_add_executable(pereklik-lan-test tests/security_lan.cpp)
        set_target_properties(pereklik-lan-test PROPERTIES AUTOMOC ON)
        target_link_libraries(pereklik-lan-test PRIVATE LineaCrypto Qt6::Network Qt6::Test)
        add_dependencies(pereklik-lan-test linea-server)
        add_test(NAME pereklik-lan COMMAND pereklik-lan-test)
        set_tests_properties(pereklik-lan PROPERTIES TIMEOUT 90
            ENVIRONMENT "PEREKLIK_TEST_SERVER=$<TARGET_FILE:linea-server>")
    endif()
endif()
