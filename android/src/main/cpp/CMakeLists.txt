cmake_minimum_required(VERSION 3.22.1)
project(app_security_handler CXX)

add_library(app_security_handler SHARED native_probe.cpp)
target_compile_features(app_security_handler PRIVATE cxx_std_17)
target_compile_options(app_security_handler PRIVATE
  -Wall -Wextra -Werror -fno-exceptions -fno-rtti -fvisibility=hidden
  -ffunction-sections -fdata-sections)
# Android 15 and later can have pages of 16 KB.
target_link_options(app_security_handler PRIVATE
  -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,-z,max-page-size=16384)
