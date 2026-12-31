cmake_minimum_required(VERSION 3.22.1)
project("miawav")

add_library(scanner_engine SHARED
    src/main/cpp/scanner_engine.cpp
)

find_library(log-lib log)
target_link_libraries(scanner_engine ${log-lib})
