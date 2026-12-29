cmake_minimum_required(VERSION 3.20)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" ZFS_VERSION LIMIT_COUNT 1)
project(FilesystemZFS VERSION ${ZFS_VERSION} LANGUAGES C CXX)
include(CTest)
find_package(OpenSSL REQUIRED)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
include(FetchContent)
set(INFILTRATR_COMMON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(INFILTRATR_COMMON_BUILD_SHARED OFF CACHE BOOL "" FORCE)
FetchContent_Declare(infiltratr_common
  GIT_REPOSITORY https://github.com/Infiltrator-Projects/Libraries.git
  GIT_TAG 2ae380271b60df3b68f12fec36ec495ef4c0abb9)
FetchContent_MakeAvailable(infiltratr_common)
# Common is a link-time dependency, never part of the ZFS installation payload.
set_property(DIRECTORY "${infiltratr_common_SOURCE_DIR}" PROPERTY EXCLUDE_FROM_ALL TRUE)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.h" "#define LD_VERSION \"${PROJECT_VERSION}\"\n")
add_library(zfs-driver SHARED
  native/zfs_disk.c native/zfs_hash.c native/zfs_mos.c native/zfs_create.c
  module/zfs_module.c)
set_target_properties(zfs-driver PROPERTIES
  PREFIX "" OUTPUT_NAME "ZFS" SUFFIX ".so" C_VISIBILITY_PRESET hidden)
target_include_directories(zfs-driver PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/native"
  "${CMAKE_CURRENT_SOURCE_DIR}/fixtures/include"
  "${CMAKE_CURRENT_SOURCE_DIR}/compat"
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_definitions(zfs-driver PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
target_compile_options(zfs-driver PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_options(zfs-driver PRIVATE -Wl,-z,defs
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/module/v2-only.map")
# One standalone Common V2 ELF. Boot supplies a read-only host at run time.
target_sources(zfs-driver PRIVATE module/standalone.c)
set_source_files_properties(module/standalone.c PROPERTIES COMPILE_OPTIONS "-fno-lto")
set_target_properties(zfs-driver PROPERTIES NO_SONAME TRUE)
target_include_directories(zfs-driver PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
target_compile_options(zfs-driver PRIVATE -ffunction-sections -fdata-sections -fvisibility=hidden
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_link_options(zfs-driver PRIVATE
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
  -nostdlib -Wl,-Bsymbolic,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,nopack-relative-relocs,-z,max-page-size=4096 -Wl,--gc-sections)
add_custom_command(TARGET zfs-driver POST_BUILD
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check-single-driver.sh" "$<TARGET_FILE:zfs-driver>"
  VERBATIM)
if(BUILD_TESTING)
  add_library(zfs-historical-analysis-test-support SHARED
    native/zfs_native.c native/zfs_analysis.c native/zfs_disk.c native/zfs_hash.c)
  target_compile_definitions(zfs-historical-analysis-test-support PRIVATE
    _GNU_SOURCE _FILE_OFFSET_BITS=64)
  target_include_directories(zfs-historical-analysis-test-support PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/compat")
  target_compile_options(zfs-historical-analysis-test-support PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(zfs-historical-analysis-test-support PRIVATE
    InfiltratrCommon::Common OpenSSL::Crypto)
  add_executable(zfs-hash-test tests/test_zfs_hash.c native/zfs_hash.c)
  target_include_directories(zfs-hash-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(zfs-hash-test PRIVATE OpenSSL::Crypto)
  add_test(NAME zfs-sha256-openssl-oracle COMMAND zfs-hash-test)
  add_executable(zfs-mos-test tests/test_zfs_mos.c native/zfs_disk.c native/zfs_hash.c native/zfs_mos.c)
  target_include_directories(zfs-mos-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/native" "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(zfs-mos-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_executable(zfs-offline tests/test_offline.c)
  target_include_directories(zfs-offline PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(zfs-offline PRIVATE ${CMAKE_DL_LIBS})
  target_compile_options(zfs-offline PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME zfs-zpl-transactions COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/offline.sh" "$<TARGET_FILE:zfs-offline>" "$<TARGET_FILE:zfs-driver>")
  add_executable(zfs-format-test tests/test_zfs_format.c)
  target_include_directories(zfs-format-test PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(zfs-format-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(zfs-format-test PRIVATE ${CMAKE_DL_LIBS})
  add_test(NAME zfs-native-format COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/format-media.sh" "$<TARGET_FILE:zfs-format-test>" "$<TARGET_FILE:zfs-driver>")
  add_executable(zfs-v2-media tests/test_zfs_v2_media.c)
  target_include_directories(zfs-v2-media PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(zfs-v2-media PRIVATE -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(zfs-v2-media PRIVATE ${CMAKE_DL_LIBS})
  add_executable(zfs-native-test tests/test_zfs_native.c)
  target_compile_definitions(zfs-native-test PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
  target_include_directories(zfs-native-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native")
  target_link_libraries(zfs-native-test PRIVATE zfs-historical-analysis-test-support InfiltratrCommon::Common OpenSSL::Crypto)
  add_test(NAME zfs-original-native-regressions COMMAND zfs-native-test)
  # Preserve the historical ZFS analyser command as a test-only native
  # executable. It is not installed and is never loaded as a filesystem ABI.
  add_executable(zfs-worker-regression native/zfs_worker.c)
  target_include_directories(zfs-worker-regression PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${CMAKE_CURRENT_SOURCE_DIR}/compat"
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${CMAKE_CURRENT_BINARY_DIR}")
  target_compile_definitions(zfs-worker-regression PRIVATE
    _GNU_SOURCE _FILE_OFFSET_BITS=64)
  target_link_libraries(zfs-worker-regression PRIVATE
    zfs-historical-analysis-test-support InfiltratrCommon::Common OpenSSL::Crypto)
  add_test(NAME zfs-analyser-source-preserved
    COMMAND zfs-worker-regression --version)
  add_executable(zfs-module-test tests/test_zfs_module.c)
  target_include_directories(zfs-module-test PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
  target_link_libraries(zfs-module-test PRIVATE OpenSSL::Crypto zfs-driver InfiltratrCommon::Common)
  add_test(NAME zfs-versioned-interface COMMAND zfs-module-test)
  add_test(NAME zfs-v2-only-exports
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_v2_exports.sh"
      "$<TARGET_FILE:zfs-driver>")
endif()
# The tracked snapshot is not the versioned PDF generated by the native release path.
set(ZFS_GENERATED_PDF "${CMAKE_CURRENT_BINARY_DIR}/Filesystem-ZFS.pdf")
add_executable(zfs-manual-compiler EXCLUDE_FROM_ALL standalone/manual.cpp)
set_target_properties(zfs-manual-compiler PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
add_custom_command(
 OUTPUT "${ZFS_GENERATED_PDF}"
 COMMAND $<TARGET_FILE:zfs-manual-compiler>
         "${CMAKE_CURRENT_SOURCE_DIR}/docs/ZFS.pdfstreams"
         "${ZFS_GENERATED_PDF}" "${PROJECT_VERSION}"
 DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION"
         "${CMAKE_CURRENT_SOURCE_DIR}/docs/ZFS.pdfstreams"
         zfs-manual-compiler
 VERBATIM)
add_custom_target(zfs-manual ALL DEPENDS "${ZFS_GENERATED_PDF}")
install(TARGETS zfs-driver LIBRARY DESTINATION /System/Filesystems)
install(FILES "${ZFS_GENERATED_PDF}"
        DESTINATION /System/Resources/Documentation)
