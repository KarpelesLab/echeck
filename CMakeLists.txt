cmake_minimum_required(VERSION 3.10)
project(echeck C)

# Set C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Compiler options - platform specific
if(WIN32)
    # Windows: avoid compiler warnings for unknown options
    add_compile_options(/W3)

    # Add define for Windows platform
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
else()
    # Unix/Linux/macOS
    add_compile_options(-Wall -pipe -O2 -g -ggdb)
endif()

# Option to use runtime loading of OpenSSL
option(OPENSSL_RUNTIME_LINK "Load OpenSSL functions at runtime using dlopen instead of linking at build time" OFF)

# Find OpenSSL using CMake's built-in module
find_package(OpenSSL REQUIRED)

# Library source files (everything except main.c)
set(LIB_SOURCES
    src/lib/common.c
    src/lib/cert_utils.c
    src/lib/sgx_quote_parser.c
    src/lib/sgx_quote_verify.c
    src/lib/sgx_utils.c
    src/lib/sgx_cert_verify.c
    src/lib/ca.c
    src/lib/echeck_quote.c
    src/lib/quote_format.c
)

# Add openssl_runtime.c if OPENSSL_RUNTIME_LINK is enabled
if(OPENSSL_RUNTIME_LINK)
    list(APPEND LIB_SOURCES src/lib/openssl_runtime.c)
    add_compile_definitions(OPENSSL_RUNTIME_LINK)
endif()

# Set library version
set(ECHECK_VERSION_MAJOR 1)
set(ECHECK_VERSION_MINOR 0)
set(ECHECK_VERSION_PATCH 0)
set(ECHECK_VERSION "${ECHECK_VERSION_MAJOR}.${ECHECK_VERSION_MINOR}.${ECHECK_VERSION_PATCH}")
set(ECHECK_SOVERSION ${ECHECK_VERSION_MAJOR})

# Add symbol visibility flags for shared library
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fvisibility=hidden")
endif()

# Create static library
add_library(libecheck_static STATIC ${LIB_SOURCES})
# Set output name to "echeck" (without "lib" prefix that CMake would add)
set_target_properties(libecheck_static PROPERTIES OUTPUT_NAME echeck)

# Create shared library
add_library(libecheck SHARED ${LIB_SOURCES})
# Set output name and version properties
set_target_properties(libecheck PROPERTIES 
    OUTPUT_NAME echeck
    VERSION ${ECHECK_VERSION}
    SOVERSION ${ECHECK_SOVERSION})

# Define ECHECK_SHARED_LIBRARY when building shared library
target_compile_definitions(libecheck PRIVATE ECHECK_SHARED_LIBRARY)
# Also define ECHECK_SHARED_LIBRARY for the static library on Windows to prevent dllimport errors
if(WIN32)
    target_compile_definitions(libecheck_static PRIVATE ECHECK_SHARED_LIBRARY)
endif()

# Include directories for static library
target_include_directories(libecheck_static PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(libecheck_static PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/include)

# Include directories for shared library
target_include_directories(libecheck PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(libecheck PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/include)

# Link with OpenSSL only if not using runtime linking
if(NOT OPENSSL_RUNTIME_LINK)
    target_link_libraries(libecheck_static PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    target_link_libraries(libecheck PRIVATE OpenSSL::SSL OpenSSL::Crypto)
else()
    # For runtime linking, link with appropriate dynamic loading library
    if(WIN32)
        # Windows doesn't need explicit linking as LoadLibrary is part of kernel32.lib
        # which is linked by default on Windows
    else()
        # Unix systems need libdl for dlopen/dlsym
        target_link_libraries(libecheck_static PRIVATE dl)
        target_link_libraries(libecheck PRIVATE dl)
    endif()
endif()

# Add executable target
add_executable(echeck src/main/main.c)

# Link against our static library
target_include_directories(echeck PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_include_directories(echeck PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/include)

# On Windows, we need to define ECHECK_SHARED_LIBRARY for the executable as well
if(WIN32)
    target_compile_definitions(echeck PRIVATE ECHECK_SHARED_LIBRARY)
endif()

# Link with the appropriate libraries
if(WIN32)
    # On Windows, link against the DLL import library
    target_link_libraries(echeck PRIVATE libecheck)

    # Add OpenSSL only if not using runtime linking
    if(NOT OPENSSL_RUNTIME_LINK)
        target_link_libraries(echeck PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
else()
    # On other platforms, link against the static library
    if(NOT OPENSSL_RUNTIME_LINK)
        target_link_libraries(echeck PRIVATE libecheck_static OpenSSL::SSL OpenSSL::Crypto)
    else()
        target_link_libraries(echeck PRIVATE libecheck_static)
    endif()
endif()

# Not needed as library version is already set above

# Install targets
install(TARGETS echeck DESTINATION bin)
install(TARGETS libecheck_static libecheck
        ARCHIVE DESTINATION lib
        LIBRARY DESTINATION lib
        RUNTIME DESTINATION bin)

# Install public header
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/include/echeck.h
        DESTINATION include)

# Generate and install pkg-config file
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/echeck.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/echeck.pc
    @ONLY
)
install(
    FILES ${CMAKE_CURRENT_BINARY_DIR}/echeck.pc
    DESTINATION lib/pkgconfig
)

# Test target
file(GLOB TEST_FILES "${CMAKE_SOURCE_DIR}/test/*.pem")

# Enable testing functionality
enable_testing()

# Add tests for each file
foreach(TEST_FILE ${TEST_FILES})
    get_filename_component(TEST_NAME ${TEST_FILE} NAME_WE)
    add_test(
        NAME test_${TEST_NAME}
        COMMAND echeck ${TEST_FILE}
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    )
endforeach()

# Raw DCAP quote test vectors (SGX and TDX, quote versions 3 to 5), verified at a
# fixed time inside the validity period of their PCK certificates
# (see test/quotes/README.md and test/quotes/expected.json)
set(QUOTE_VALID_AT 1798761600)
file(GLOB QUOTE_FILES "${CMAKE_SOURCE_DIR}/test/quotes/*.dat")
list(SORT QUOTE_FILES)

foreach(QUOTE_FILE ${QUOTE_FILES})
    get_filename_component(QUOTE_NAME ${QUOTE_FILE} NAME_WE)
    add_test(
        NAME quote_${QUOTE_NAME}
        COMMAND echeck --quote --time=${QUOTE_VALID_AT} ${QUOTE_FILE}
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    )
endforeach()

# Library tests on the quote vectors: tampering, malformed headers, API checks
add_executable(test_quotes src/test/test_quotes.c)
target_include_directories(test_quotes PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(WIN32)
    target_compile_definitions(test_quotes PRIVATE ECHECK_SHARED_LIBRARY)
    target_link_libraries(test_quotes PRIVATE libecheck)
    if(NOT OPENSSL_RUNTIME_LINK)
        target_link_libraries(test_quotes PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    endif()
elseif(NOT OPENSSL_RUNTIME_LINK)
    target_link_libraries(test_quotes PRIVATE libecheck_static OpenSSL::SSL OpenSSL::Crypto)
else()
    target_link_libraries(test_quotes PRIVATE libecheck_static)
endif()
add_test(NAME quote_library_checks COMMAND test_quotes ${QUOTE_FILES})

# CLI measurement and time checks
set(TDX_V4_QUOTE "${CMAKE_SOURCE_DIR}/test/quotes/tdx-v4.dat")
set(TDX_V4_MRTD "91eb2b44d141d4ece09f0c75c2c53d247a3c68edd7fafe8a3520c942a604a407de03ae6dc5f87f27428b2538873118b7")
string(REPLACE "0" "1" TDX_V4_WRONG_MRTD "${TDX_V4_MRTD}")
add_test(NAME cli_mrtd_match
    COMMAND echeck --quote --time=${QUOTE_VALID_AT} --mrtd=${TDX_V4_MRTD} ${TDX_V4_QUOTE})
add_test(NAME cli_mrtd_mismatch
    COMMAND echeck --quote --time=${QUOTE_VALID_AT} --mrtd=${TDX_V4_WRONG_MRTD} ${TDX_V4_QUOTE})
add_test(NAME cli_mrenclave_on_tdx
    COMMAND echeck --quote --time=${QUOTE_VALID_AT}
            --mrenclave=0000000000000000000000000000000000000000000000000000000000000000 ${TDX_V4_QUOTE})
add_test(NAME cli_quote_expired
    COMMAND echeck --quote --time=2082758400 ${TDX_V4_QUOTE})
add_test(NAME cli_certificate_as_quote
    COMMAND echeck --quote --time=${QUOTE_VALID_AT} ${CMAKE_SOURCE_DIR}/test/sample.pem)
set_tests_properties(cli_mrtd_mismatch cli_mrenclave_on_tdx cli_quote_expired cli_certificate_as_quote
    PROPERTIES WILL_FAIL TRUE)

# Custom target to run all tests
add_custom_target(run_tests
    COMMAND ${CMAKE_COMMAND} -E echo "Running tests on all certificate files in test directory..."
    COMMAND ${CMAKE_COMMAND} -E echo "Using built-in CA certificates"
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    DEPENDS echeck test_quotes
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
)