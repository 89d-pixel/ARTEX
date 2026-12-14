cmake_minimum_required(VERSION 3.22.1)
project(fixturelogic C)
add_library(fixturelogic SHARED fixturelogic.c)
target_compile_options(fixturelogic PRIVATE -Wall -Wextra -Werror)
