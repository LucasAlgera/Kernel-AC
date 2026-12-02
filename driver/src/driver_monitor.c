#include "driver_monitor.h"


LIST_ENTRY g_ImageList;
FAST_MUTEX g_ImageListLock;

PVOID g_BootCallbackHandle = NULL;
BOOLEAN g_InitFinished = FALSE;

NTSTATUS RegisterImageMonitoring(BOOLEAN enableBootCallbacks)
{
	InitializeListHead(&g_ImageList);
	ExInitializeFastMutex(&g_ImageListLock);

	NTSTATUS status = PsSetLoadImageNotifyRoutine(&PloadImageNotifyRoutine);

	if (enableBootCallbacks)
		g_BootCallbackHandle = IoRegisterBootDriverCallback(&BootDriverCallbackFunction, NULL);

	if (enableBootCallbacks && g_BootCallbackHandle == NULL)
		status = STATUS_UNSUCCESSFUL;

	g_InitFinished = TRUE;

	return status;
}

NTSTATUS UnRegisterImageMonitoring()
/*
This function both unregisters to the image load notification routine AND 
drains the linked list containing the image entries. 
*/
{
	PsRemoveLoadImageNotifyRoutine(PloadImageNotifyRoutine);

	ExAcquireFastMutex(&g_ImageListLock);
	while (!IsListEmpty(&g_ImageList))
	{
		PLIST_ENTRY entry = RemoveHeadList(&g_ImageList);
		PDRIVER_INFO record = CONTAINING_RECORD(entry, DRIVER_INFO, ListEntry);

		ExFreePoolWithTag(record, 'meti');
	}
	ExReleaseFastMutex(&g_ImageListLock);

	return STATUS_SUCCESS;
}

VOID BootDriverCallbackFunction(
	PVOID CallbackContext, 
	BDCB_CALLBACK_TYPE Classification, 
	PBDCB_IMAGE_INFORMATION ImageInformation 
)
{
	UNREFERENCED_PARAMETER(CallbackContext);
	UNREFERENCED_PARAMETER(Classification);
	UNREFERENCED_PARAMETER(ImageInformation);
	return;
}

VOID PloadImageNotifyRoutine(
	PUNICODE_STRING FullImageName, 
	HANDLE ProcessId, 
	PIMAGE_INFO ImageInfo 
)
{
	UNREFERENCED_PARAMETER(FullImageName);

	if (ImageInfo == NULL)
		return;

	if (ImageInfo->ImageBase == NULL || ImageInfo->ImageSize == 0)
		return;

	if (ProcessId == 0 && ImageInfo->SystemModeImage == TRUE) // Is the loaded image a kernel-driver?
	{
		PDRIVER_INFO item = (PDRIVER_INFO)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(DRIVER_INFO), 'meti');
		if (item == NULL)
			return;

		RtlZeroMemory(item, sizeof(DRIVER_INFO));

		item->ImageBase = ImageInfo->ImageBase;
		item->ImageSize = ImageInfo->ImageSize;
		
		ExAcquireFastMutex(&g_ImageListLock);
		InsertHeadList(&g_ImageList, &item->ListEntry);
		ExReleaseFastMutex(&g_ImageListLock);

	}
}

BOOLEAN IsAddressInLoadedImage(const PVOID addr)
{
	if (addr == NULL || g_InitFinished)
		return FALSE;

	SIZE_T rawAddress = (SIZE_T)addr;

	ExAcquireFastMutex(&g_ImageListLock);

	for (PLIST_ENTRY entry = g_ImageList.Flink; entry != &g_ImageList; entry = entry->Flink)
	{
		PDRIVER_INFO info = CONTAINING_RECORD(entry, DRIVER_INFO, ListEntry);
		
		if (rawAddress >= (SIZE_T)info->ImageBase &&
			rawAddress < ((SIZE_T)info->ImageBase + info->ImageSize)) // Is the address inside of the image?
		{
			ExReleaseFastMutex(&g_ImageListLock);
			return TRUE;
		}
	}
	ExReleaseFastMutex(&g_ImageListLock);

	return FALSE;
}