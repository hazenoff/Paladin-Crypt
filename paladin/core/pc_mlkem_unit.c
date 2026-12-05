/* Paladin Crypt -- single compilation unit for mlkem-native with the Paladin config (used by the Visual Studio
 * project, where a quoted /D value is fragile; CMake and the Makefile pass the same define on the command line). */
#define MLK_CONFIG_FILE "pc_mlkem_config.h"
#include "third_party/mlkem-native/mlkem_native.c"
