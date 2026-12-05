# Paladin Crypt core -- portable test build (MSVC on Windows, GCC/Clang/MinGW elsewhere).
# Produces: pccore (static), pc_test_vectors (console test that must PASS on every platform).
cmake_minimum_required(VERSION 3.16)
project(paladin_crypt_core C)
set(CMAKE_C_STANDARD 11)

set(VC ${CMAKE_CURRENT_SOURCE_DIR}/../../src)
file(GLOB HQC_SRC ${CMAKE_CURRENT_SOURCE_DIR}/third_party/hqc5/*.c)

set(VC_SRC
  ${VC}/Crypto/Aescrypt.c ${VC}/Crypto/Aeskey.c ${VC}/Crypto/Aestab.c
  ${VC}/Crypto/Argon2/src/argon2.c ${VC}/Crypto/Argon2/src/core.c ${VC}/Crypto/Argon2/src/ref.c
  ${VC}/Crypto/Argon2/src/opt_sse2.c ${VC}/Crypto/Argon2/src/opt_avx2.c ${VC}/Crypto/Argon2/src/selftest.c
  ${VC}/Crypto/Argon2/src/blake2/blake2b.c
  ${VC}/Crypto/Twofish.c ${VC}/Crypto/SerpentFast.c)
# Twofish/Serpent portable C paths in this build (TwofishInstance layout must match pc_vcglue.c); the solution build
# (src/PaladinCore) links Crypto.lib with VeraCrypt's asm/SIMD paths instead. Both pass the same known answers.
set_source_files_properties(${VC}/Crypto/Twofish.c ${VC}/Crypto/SerpentFast.c pc_vcglue.c PROPERTIES COMPILE_DEFINITIONS CRYPTOPP_DISABLE_X86ASM)

if(MINGW)
  list(APPEND VC_SRC ${CMAKE_CURRENT_SOURCE_DIR}/mingw_cpu_stub.c)
else()
  list(APPEND VC_SRC ${VC}/Crypto/cpu.c ${VC}/Crypto/Sha2Intel.c)
endif()
if(MSVC)
  # cpu.c probes RDRAND/RDSEED through VeraCrypt's MASM helpers (as in Crypto.vcxproj)
  enable_language(ASM_MASM)
  list(APPEND VC_SRC ${VC}/Crypto/rdrand.c)
  set(VC_ASM ${VC}/Crypto/rdrand_ml.asm ${VC}/Crypto/rdseed_ml.asm)
  # same flags as Crypto.vcxproj: ml64 /D_M_X64 /W3 /Cx
  set_source_files_properties(${VC_ASM} PROPERTIES COMPILE_OPTIONS "/D_M_X64;/W3;/Cx")
endif()

add_library(pccore STATIC
  pc_keccak.c pc_sym.c pc_chacha.c pc_core.c pc_l4.c pc_layers.c pc_container.c pc_vcglue.c pc_testapi.c
  third_party/mlkem-native/mlkem_native.c third_party/mldsa-native/mldsa_native.c third_party/monocypher/monocypher.c
  third_party/slhdsa-c/slh_dsa.c third_party/slhdsa-c/slh_shake.c third_party/slhdsa-c/sha3_api.c third_party/slhdsa-c/sha3_f1600.c
  ${HQC_SRC} ${VC_SRC} ${VC_ASM})

target_include_directories(pccore PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}
  PRIVATE ${VC} ${VC}/Crypto ${VC}/Crypto/Argon2/include third_party/mlkem-native third_party/mldsa-native third_party/oqs-shim)
target_compile_definitions(pccore PRIVATE ARGON2_NO_THREADS HQC_ARCH_REF=1 PQCHQC_NAMESPACE_PREFIX=PC_HQC5_
  USE_OQS_RANDOMBYTES)
# mlkem/mldsa sources take their config file; pc_core.c sets the same names itself before including the headers
set_source_files_properties(third_party/mlkem-native/mlkem_native.c PROPERTIES COMPILE_DEFINITIONS MLK_CONFIG_FILE="pc_mlkem_config.h")
set_source_files_properties(third_party/mldsa-native/mldsa_native.c PROPERTIES COMPILE_DEFINITIONS MLD_CONFIG_FILE="pc_mldsa_config.h")

if(MSVC)
  target_compile_definitions(pccore PRIVATE _CRT_SECURE_NO_WARNINGS)
  set_source_files_properties(${VC}/Crypto/Argon2/src/opt_avx2.c PROPERTIES COMPILE_OPTIONS "/arch:AVX2")
  target_link_libraries(pccore PUBLIC bcrypt)
else()
  if(NOT WIN32)
    target_compile_definitions(pccore PRIVATE TC_UNIX TC_LINUX)
  else()
    target_link_libraries(pccore PUBLIC bcrypt)
  endif()
  set_source_files_properties(${VC_SRC} PROPERTIES COMPILE_OPTIONS "-msse2;-mssse3;-msse4.1;-maes;-mpclmul;-msha")
  set_source_files_properties(${VC}/Crypto/Argon2/src/opt_avx2.c PROPERTIES COMPILE_OPTIONS "-mavx2;-msse4.1")
endif()

add_executable(pc_test_vectors ../tests/c/test_vectors.c)
target_link_libraries(pc_test_vectors PRIVATE pccore)
target_include_directories(pc_test_vectors PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
