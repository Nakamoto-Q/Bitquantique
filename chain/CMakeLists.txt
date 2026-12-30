cmake_minimum_required(VERSION 3.20)
project(nakamoto_q LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Keep local build paths out of binaries/debug info.
add_compile_options(-ffile-prefix-map=${CMAKE_SOURCE_DIR}=.)
add_compile_options(-fdebug-prefix-map=${CMAKE_SOURCE_DIR}=.)

# Hardening: stack protector everywhere, FORTIFY in optimized builds.
include(CheckCXXCompilerFlag)
check_cxx_compiler_flag("-fstack-protector-strong" NQ_HAS_STACK_PROTECTOR)
if(NQ_HAS_STACK_PROTECTOR)
    add_compile_options(-fstack-protector-strong)
endif()
if(NOT APPLE AND CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    add_compile_definitions(_FORTIFY_SOURCE=2)
endif()

find_package(OpenSSL 4.0 REQUIRED)
find_package(Threads REQUIRED)
find_library(OQS_LIBRARY NAMES oqs REQUIRED)

add_library(randomx STATIC IMPORTED)
set_target_properties(randomx PROPERTIES
    IMPORTED_LOCATION ${CMAKE_CURRENT_SOURCE_DIR}/third_party/lib/librandomx.a
    INTERFACE_INCLUDE_DIRECTORIES ${CMAKE_CURRENT_SOURCE_DIR}/third_party/RandomX/src
)

add_library(nqcore
    src/pqc/bytes.cpp
    src/pqc/hash.cpp
    src/pqc/sig.cpp
    src/pqc/kem.cpp
    src/pqc/address.cpp
    src/monetary.cpp
    src/rules.cpp
    src/genesis.cpp
    src/finality.cpp
    src/tx.cpp
    src/merkle.cpp
    src/block.cpp
    src/utxo.cpp
    src/pow.cpp
    src/chainstate.cpp
    src/mempool.cpp
    src/address_codec.cpp
    src/wallet.cpp
    src/keyfile.cpp
    src/authority.cpp
    src/p2p.cpp
    src/storage.cpp
    src/transport.cpp
    src/verified_cache.cpp
)
target_include_directories(nqcore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(nqcore PUBLIC OpenSSL::Crypto ${OQS_LIBRARY} randomx Threads::Threads)
target_compile_options(nqcore PRIVATE -Wall -Wextra -Wpedantic)

enable_testing()
add_executable(nq_tests tests/test_main.cpp)
target_link_libraries(nq_tests PRIVATE nqcore)
add_test(NAME nq_tests COMMAND nq_tests)

add_executable(nq_mint_genesis tools/mint_genesis.cpp)
target_link_libraries(nq_mint_genesis PRIVATE nqcore)

add_executable(nq_gen_authorities tools/gen_authorities.cpp)
target_link_libraries(nq_gen_authorities PRIVATE nqcore)

add_executable(nq_wallet tools/nq_wallet.cpp)
target_link_libraries(nq_wallet PRIVATE nqcore)

add_executable(nq_authority tools/nq_authority.cpp)
target_link_libraries(nq_authority PRIVATE nqcore)

add_executable(nq_node tools/nq_node.cpp)
target_link_libraries(nq_node PRIVATE nqcore)

option(NQ_BUILD_FUZZERS "Build libFuzzer targets (requires clang)" OFF)
if(NQ_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "NQ_BUILD_FUZZERS requires clang with libFuzzer")
    endif()
    target_compile_options(nqcore PUBLIC -fsanitize=fuzzer-no-link,address,undefined
                           -fno-omit-frame-pointer)
    target_link_options(nqcore PUBLIC -fsanitize=address,undefined)
    foreach(fuzz_target fuzz_p2p fuzz_tx fuzz_block fuzz_sig fuzz_sig2)
        add_executable(${fuzz_target} fuzz/${fuzz_target}.cpp)
        target_link_libraries(${fuzz_target} PRIVATE nqcore)
        target_compile_options(${fuzz_target} PRIVATE -fsanitize=fuzzer,address,undefined
                               -fno-omit-frame-pointer)
        target_link_options(${fuzz_target} PRIVATE -fsanitize=fuzzer,address,undefined)
    endforeach()
    add_executable(fuzz_p2p_state fuzz/fuzz_p2p_state.cpp)
    target_link_libraries(fuzz_p2p_state PRIVATE nqcore)
    target_compile_options(fuzz_p2p_state PRIVATE -fsanitize=fuzzer,address,undefined
                           -fno-omit-frame-pointer)
    target_link_options(fuzz_p2p_state PRIVATE -fsanitize=fuzzer,address,undefined)
    target_compile_definitions(fuzz_p2p_state PRIVATE
                               NQ_CHAIN_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    add_executable(nq_fuzz_sig2_seed fuzz/gen_fuzz_sig2_seed.cpp)
    target_link_libraries(nq_fuzz_sig2_seed PRIVATE nqcore)
    target_compile_options(nq_fuzz_sig2_seed PRIVATE -fsanitize=address,undefined
                           -fno-omit-frame-pointer)
    target_link_options(nq_fuzz_sig2_seed PRIVATE -fsanitize=address,undefined)
endif()
