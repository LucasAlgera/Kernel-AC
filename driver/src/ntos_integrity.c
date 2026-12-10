#include "ntos_integrity.h"
#include <aux_klib.h>

NTSTATUS PerformOSIntegrityChecks()
/*
Bootkits like SandboxBootkit and EfiGuard try to patch ntoskrnl.exe to prevent PatchGuard from running. 
PatchGuard makes sure vital kernel structures like the SSDT, HAL code, GDT and more. 
Validating whether the code sections of ntoskrnl are untouched is important for system integrity. 

https://github.com/Mattiwatti/EfiGuard
https://github.com/thesecretclub/SandboxBootkit
*/
{
    PVOID TextBase;
    ULONG TextSize;
    
    if (!GetNtoskrnlTextSection(&TextBase, &TextSize))
    {
        DbgPrint("[AC] Could not find ntoskrnl! \n");
        return STATUS_UNSUCCESSFUL;

    }
    DbgPrint("[AC] Found ntoskrnl! \n");

    // The following code patterns are from SandboxBootkit. They try to patch up these instructions, whereas I try to validate them
    // https://github.com/thesecretclub/SandboxBootkit/blob/main/SandboxBootkit/PatchNtoskrnl.cpp

    /*
    nt!KiSwInterrupt
    .text:00000001403FD24E FB                    sti
    .text:00000001403FD24F 48 8D 4D 80           lea     rcx, [rbp+0E8h+var_168]
    .text:00000001403FD253 E8 E8 C2 FD FF        call    KiSwInterruptDispatch
    .text:00000001403FD258 FA                    cli
    */

    BOOLEAN KiSwInterruptDispatchCall = FIND_PATTERN(TextBase, TextSize, "\xFB\x48\x8D\xCC\xCC\xE8\xCC\xCC\xCC\xCC\xFA", 11);
    if (!KiSwInterruptDispatchCall)
        DbgPrint("[AC] KiSwInterruptDispatchCall Is patched! \n");

    /*
    nt!KiMcaDeferredRecoveryService
    .text:00000001401CCA30 33 C0                 xor     eax, eax
    .text:00000001401CCA32 8B D8                 mov     ebx, eax
    .text:00000001401CCA34 8B F8                 mov     edi, eax
    .text:00000001401CCA36 8B E8                 mov     ebp, eax
    .text:00000001401CCA38 4C 8B D0              mov     r10, rax
    */
    BOOLEAN KiMcaDeferredRecoveryService = FIND_PATTERN(TextBase, TextSize, "\x33\xC0\x8B\xD8\x8B\xF8\x8B\xE8\x4C\x8B\xD0", 11);
    if (!KiMcaDeferredRecoveryService)
        DbgPrint("[AC] KiMcaDeferredRecoveryService Is patched! \n");


    // TODO: Verify SigKeInitAmd64SpecificState integrity (actual Patchguard initialization)
    // https://blog.talosintelligence.com/the-windows-81-kernel-patch-protection/#patchguard-v8-internal-architecture

    return STATUS_SUCCESS;
}

BOOLEAN GetNtoskrnlTextSection(_Out_ PVOID* TextBase, _Out_ ULONG* TextSize)
{
    uintptr_t addr; // address jumping through the PE
    int exeHdr;
    ULONG text_size;
    USHORT sections, sOptHdr;

    // using uintptr_t to do pointer math
    uintptr_t kernelBase =  (uintptr_t)GetNTOSKRNL();

    if((PVOID)kernelBase == NULL || (*(PUSHORT)kernelBase) != IMAGE_DOS_SIGNATURE)
    {
        *TextBase = NULL;
        *TextSize = 0;
        return FALSE;
    }
    
    exeHdr = *(int*)(kernelBase + 0x3C);    // File address of new exe header
    addr = kernelBase + exeHdr;             // PE magic
    sections = *(USHORT*)(addr + 0x6);      // Amount of sections
    sOptHdr = *(USHORT*)(addr + 0x14);      // Size of OptionalHeader
    addr = addr + 0x18;                     // Optional header
    addr = addr + sOptHdr;                  // Section header

    for (USHORT i = 0; i < sections; i++)
    {
        if (RtlCompareMemory((PVOID)addr, ".text", 5) == 5)
        {
            *TextBase = (PVOID)(kernelBase + *(DWORD*)(addr + 0x0C));
            text_size = *(ULONG*)(addr + 0x08);
            *TextSize = text_size;
            return TRUE;
        }
        addr += SECTION_HEADER_LENGTH;
    }

    *TextBase = NULL;
    *TextSize = 0;

    return FALSE;
}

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

    PVOID KernelBase = modules->Modules[0].ImageBase;
    
    ExFreePoolWithTag(modules, '_dom');

    return KernelBase;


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

NTSTATUS EnforceIOMMU()
/*
IOMMU (I/O Memory Management Unit) is a hardware component in the CPU which translates memory addresses for I/O devices and DMA devices.
It's roughly said very similar to the MMU translates virtual addresses to physical addresses for the processor, but now for I/O hardware.

Some nice sources about IOMMU + DMA security:
    Intel: A Tour Beyond BIOS - Using IOMMU for DMA Protection in UEFI Firmware
    https://www.intel.com/content/dam/develop/external/us/en/documents/intel-whitepaper-using-iommu-for-dma-protection-in-uefi-820238.pdf

    AMD: 990FX/990X/970  BIOS Developer’s Guide, Chapter 4.11 (Architectural Details of IOMMU)
    https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/programmer-references/48694.pdf
*/
{
    BOOLEAN DMAProtectionEnabled = FALSE;

    NTSTATUS status = AuxKlibInitialize();
    if (!NT_SUCCESS(status))
        return status;


    // Querying the ACPI firmware table for the IOMMU/DMA reporting structures (IVRS, DMAR)

    ULONG returnLength = 0;
    status = AuxKlibGetSystemFirmwareTable('ACPI', 'RAMD', NULL, 0, &returnLength); // DMAR (Intel VT-d)
    if ((NT_SUCCESS(status) || status == STATUS_BUFFER_TOO_SMALL) && returnLength != 0)
    {
        PVOID buff = ExAllocatePool2(POOL_FLAG_NON_PAGED, returnLength, 'mrif');

        status = AuxKlibGetSystemFirmwareTable('ACPI', 'RAMD', buff, returnLength, &returnLength); // DMAR (Intel VT-d)

        if (NT_SUCCESS(status) && returnLength >= 38 && buff != NULL)
        {
            /*
            The Flags field in the DMA Remapping Reporting Structure contains information on the status of DMAR
            https://software.intel.com/sites/default/files/managed/c5/15/vt-directed-io-spec.pdf - Chapter 8.1
            */
            BYTE Flags = *((BYTE*)buff + 37); // Flags offset = 37

            // is DMA_CTRL_PLATFORM_OPT_IN_FLAG (bit 2) set?
            if (Flags & 0x04)
            {
                DMAProtectionEnabled = TRUE;
            }
        }
        if (buff != NULL)
            ExFreePoolWithTag(buff, 'mrif');
    }

    if (NT_SUCCESS(status) && DMAProtectionEnabled)
        return STATUS_SUCCESS;

    status = AuxKlibGetSystemFirmwareTable('ACPI', 'SRVI', NULL, 0, &returnLength); // IVRS (AMD-Vi)
    if ((NT_SUCCESS(status) || status == STATUS_BUFFER_TOO_SMALL) && returnLength != 0)
    {
        PVOID buff = ExAllocatePool2(POOL_FLAG_NON_PAGED, returnLength, 'mrif');

        status = AuxKlibGetSystemFirmwareTable('ACPI', 'SRVI', buff, returnLength, &returnLength); // IVRS (AMD-Vi)

        if (NT_SUCCESS(status) && returnLength >= 40 && buff != NULL)
        {
            /*
            The IVinfo field in the I/O Virtualization Reporting Structure contains information on the status of IVRS
            https://clara.nz/docs/xdevs/AMD/_IOMMU/IOMMU%20-%20AMD%20IO%20Virtualization%20Technology%20Specification.%20[rev.1.26].[2009-02-11].pdf - Table 23 + 24
            */
            DWORD IVinfo = *(DWORD*)((BYTE*)buff + 36); // Flags offset = 36

            // is DmaGuardOptIn (bit 1) set?
            if (IVinfo & 0x02)
            {
                DMAProtectionEnabled = TRUE;
            }
        }
        if (buff != NULL)
            ExFreePoolWithTag(buff, 'mrif');
    }
    if (NT_SUCCESS(status) && DMAProtectionEnabled)
        return STATUS_SUCCESS;

    return STATUS_UNSUCCESSFUL;
}

// FindPattern and ComparePattern code from SandboxBootKit
// https://github.com/thesecretclub/SandboxBootkit/blob/main/SandboxBootkit/EfiUtils.cpp
BOOLEAN FindPattern(UINT8* Base, SIZE_T Size, UINT8* Pattern, SIZE_T PatternLen)
{
    Size -= PatternLen;

    for (size_t i = 0; i <= Size; ++i)
    {
        UINT8* Address = &Base[i];

        if (ComparePattern(Address, Pattern, PatternLen))
        {
            return TRUE;
        }
    }

    return FALSE;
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