#include "ntos_integrity.h"

PVOID GetNTOSKRNL()
{
    PAGED_CODE();

    ULONG size;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);

    if (!NT_SUCCESS(status) && status != STATUS_INFO_LENGTH_MISMATCH) return NULL;

    PRTL_PROCESS_MODULES modules = (PRTL_PROCESS_MODULES)ExAllocatePool2(POOL_FLAG_PAGED, size, '_dom');
    if (modules == NULL)
        return NULL;

    status = ZwQuerySystemInformation(SystemModuleInformation, modules, size, &size);

    if (!NT_SUCCESS(status))
    {
        ExFreePoolWithTag(modules, '_dom');
        return NULL;
    }

    // Normally Modules[0] is ntoskrnl.exe, but is not explicitly documented
    //PCHAR kernelPath = (PCHAR)modules->Modules[0].FullPathName;
    return modules->Modules[0].ImageBase;


    /*
    for (ULONG i = 0; i < modules->NumberOfModules; i++)
    {
        ANSI_STRING moduleName;
        ANSI_STRING targetName;

        RtlInitAnsiString(&targetName, "ntoskrnl.exe");

        for (ULONG i = 0; i < modules->NumberOfModules; i++)
        {
            PCHAR fullPath = (PCHAR)modules->Modules[i].FullPathName;
            PCHAR fileName = fullPath;

            // Extract filename
            for (PCHAR p = fullPath; *p; p++)
            {
                if (*p == '\\' || *p == '/')
                    fileName = p + 1;
            }

            RtlInitAnsiString(&moduleName, fileName);

            if (RtlEqualString(&moduleName, &targetName, TRUE))
            {
                // ntoskrnl.exe found
            }
        }
    }
    */
}

// FindPattern and ComparePattern code from SandboxBootKit
// https://github.com/thesecretclub/SandboxBootkit/blob/main/SandboxBootkit/EfiUtils.cpp
UINT8* FindPattern(UINT8* Base, SIZE_T Size, UINT8* Pattern, SIZE_T PatternLen)
{
    Size -= PatternLen;

    for (size_t i = 0; i <= Size; ++i)
    {
        UINT8* Address = &Base[i];

        if (ComparePattern(Address, Pattern, PatternLen))
        {
            return Address;
        }
    }

    return NULL;
}

BOOLEAN ComparePattern(UINT8* Base, UINT8* Pattern, SIZE_T PatternLen)
{
    for (; PatternLen; ++Base, ++Pattern, PatternLen--)
    {
        if (*Pattern != 0xCC && *Base != *Pattern)
        {
            return FALSE;
        }
    }

    return TRUE;
}