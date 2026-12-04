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