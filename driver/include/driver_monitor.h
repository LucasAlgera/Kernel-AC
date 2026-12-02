#pragma once
#include "common.h"

typedef struct _DRIVER_INFO
{
	LIST_ENTRY ListEntry;
	PVOID ImageBase; 
	SIZE_T ImageSize;
} DRIVER_INFO, *PDRIVER_INFO;

typedef struct _DM_REPORT
{
	BOOLEAN FlaggedHypervisor;
} DM_REPORT, *PDM_REPORT;

extern LIST_ENTRY g_ImageList;
extern KSPIN_LOCK  g_ImageListLock;

extern PVOID g_BootCallbackHandle;
extern BOOLEAN g_InitFinished;

NTSTATUS RegisterImageMonitoring(BOOLEAN enableBootCallbacks);

NTSTATUS UnRegisterImageMonitoring();

NTSTATUS PreFillDriverList();

VOID BootDriverCallbackFunction(
	PVOID CallbackContext,
	BDCB_CALLBACK_TYPE Classification,
	PBDCB_IMAGE_INFORMATION ImageInformation
);

VOID PloadImageNotifyRoutine(
	PUNICODE_STRING FullImageName,
	HANDLE ProcessId,
	PIMAGE_INFO ImageInfo
);

BOOLEAN IsAddressInLoadedImage(const PVOID addr);

BOOLEAN IsLoadedDriverHypervisor(PUNICODE_STRING FullPathName);

NTSTATUS GetDriverMonitorReport(PReport rp);

typedef struct _RTL_PROCESS_MODULE_INFORMATION
{
	PVOID Section;
	PVOID MappedBase;
	PVOID ImageBase;
	ULONG ImageSize;
	ULONG Flags;
	USHORT LoadOrderIndex;
	USHORT InitOrderIndex;
	USHORT LoadCount;
	USHORT OffsetToFileName;
	UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, * PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES
{
	ULONG NumberOfModules;
	_Field_size_(NumberOfModules) RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, * PRTL_PROCESS_MODULES;