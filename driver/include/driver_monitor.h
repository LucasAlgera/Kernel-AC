#pragma once
#include "common.h"

typedef struct _DRIVER_INFO
{
	LIST_ENTRY ListEntry;
	PVOID ImageBase; 
	SIZE_T ImageSize;
} DRIVER_INFO, *PDRIVER_INFO;

LIST_ENTRY g_ImageList;
FAST_MUTEX g_ImageListLock;

PVOID g_BootCallbackHandle = NULL;

NTSTATUS RegisterImageMonitoring(BOOLEAN enableBootCallbacks);

NTSTATUS UnRegisterImageMonitoring();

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