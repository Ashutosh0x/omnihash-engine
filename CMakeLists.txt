cmake_minimum_required(VERSION 3.20)
project(omnihash_native LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(OMNI_SOURCES
    src/cpu_engine.cpp
    src/telemetry.cpp
    src/gpu_opencl.cpp
    src/net_tls.cpp
)

# Enable optional CUDA acceleration when nvcc is installed
include(CheckLanguage)
check_language(CUDA)
if(CMAKE_CUDA_COMPILER)
    enable_language(CUDA)
    set(CMAKE_CUDA_STANDARD 17)
    list(APPEND OMNI_SOURCES src/gpu_engine.cu)
    add_compile_definitions(OMNIHASH_HAS_CUDA=1)
else()
    add_compile_definitions(OMNIHASH_HAS_CUDA=0)
endif()

add_library(omnihash_native STATIC ${OMNI_SOURCES})
target_include_directories(omnihash_native PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

if(MSVC)
    target_compile_options(omnihash_native PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:/O2 /W4 /EHsc /arch:AVX2>
    )
else()
    include(CheckCXXCompilerFlag)
    target_compile_options(omnihash_native PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-O3 -Wall -Wextra>)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
        check_cxx_compiler_flag("-march=native" HAS_MARCH_NATIVE)
        if(HAS_MARCH_NATIVE)
            target_compile_options(omnihash_native PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-march=native>)
        endif()
        check_cxx_compiler_flag("-msha" HAS_MSHA)
        if(HAS_MSHA)
            target_compile_options(omnihash_native PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-msha>)
        endif()
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
        check_cxx_compiler_flag("-march=armv8-a+crypto" HAS_ARMV8_CRYPTO)
        if(HAS_ARMV8_CRYPTO)
            target_compile_options(omnihash_native PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-march=armv8-a+crypto>)
        endif()
    endif()
endif()
