#pragma once
#include "common.h"

#define SECTION_HEADER_LENGTH 0x28
#define IMAGE_DOS_SIGNATURE   0x5A4D

NTSTATUS PerformOSIntegrityChecks();

BOOLEAN GetNtoskrnlTextSection(_Out_ PVOID* TextBase, _Out_ ULONG* TextSize);

PVOID GetNTOSKRNL();

NTSTATUS EnforceIOMMU();


// Begin SandboxBootKit

// FindPattern + ComparePattern code from SandboxBootKit: 
// https://github.com/thesecretclub/SandboxBootkit/blob/main/SandboxBootkit/EfiUtils.hpp

#define FIND_PATTERN(Base, Size, Pattern, PatternLen) FindPattern((UINT8*)Base, Size, (UINT8*)Pattern, PatternLen);

BOOLEAN FindPattern(UINT8* Base, SIZE_T Size, UINT8* Pattern, SIZE_T PatternLen);

BOOLEAN ComparePattern(UINT8* Base, UINT8* Pattern, SIZE_T PatternLen);

// End SandboxBootKit