#pragma once
#include "common.h"

NTSTATUS PerformIntegrityChecks();

PVOID GetNTOSKRNL();

PVOID GetTextSection(PVOID ImageBase);


// FindPattern + ComparePattern code from SandboxBootKit: 
// https://github.com/thesecretclub/SandboxBootkit/blob/main/SandboxBootkit/EfiUtils.hpp
#define FIND_PATTERN(Base, Size, Pattern) FindPattern((uint8_t*)Base, Size, (uint8_t*)Pattern, ARRAY_SIZE(Pattern) - 1);

UINT8* FindPattern(UINT8* Base, SIZE_T Size, UINT8* Pattern, SIZE_T PatternLen);
BOOLEAN ComparePattern(UINT8* Base, UINT8* Pattern, SIZE_T PatternLen);