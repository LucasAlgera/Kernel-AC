#include "driver_monitor.h"


LIST_ENTRY g_ImageList;
KSPIN_LOCK  g_ImageListLock;

PVOID g_BootCallbackHandle = NULL;
BOOLEAN g_InitFinished = FALSE;

NTSTATUS RegisterImageMonitoring(BOOLEAN enableBootCallbacks)
{
	InitializeListHead(&g_ImageList);
	KeInitializeSpinLock(&g_ImageListLock);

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

	KIRQL oldIrql;
	KeAcquireSpinLock(&g_ImageListLock, &oldIrql);

	while (!IsListEmpty(&g_ImageList))
	{
		PLIST_ENTRY entry = RemoveHeadList(&g_ImageList);
		PDRIVER_INFO record = CONTAINING_RECORD(entry, DRIVER_INFO, ListEntry);

		ExFreePoolWithTag(record, 'meti');
	}
	KeReleaseSpinLock(&g_ImageListLock, oldIrql);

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
		
		KIRQL oldIrql;
		KeAcquireSpinLock(&g_ImageListLock, &oldIrql);
		InsertHeadList(&g_ImageList, &item->ListEntry);
		KeReleaseSpinLock(&g_ImageListLock, oldIrql);

	}
}

BOOLEAN IsAddressInLoadedImage(const PVOID addr)
{
	if (addr == NULL || !g_InitFinished)
		return FALSE;

	SIZE_T rawAddress = (SIZE_T)addr;

	KIRQL oldIrql = 0;
	KeAcquireSpinLock(&g_ImageListLock, &oldIrql);

	int count = 0;

	for (PLIST_ENTRY entry = g_ImageList.Flink; entry != &g_ImageList; entry = entry->Flink)
	{
		PDRIVER_INFO info = CONTAINING_RECORD(entry, DRIVER_INFO, ListEntry);
		
		if (rawAddress >= (SIZE_T)info->ImageBase &&
			rawAddress < ((SIZE_T)info->ImageBase + info->ImageSize)) // Is the address inside of the image?
		{
			KeReleaseSpinLock(&g_ImageListLock, oldIrql);
			return TRUE;
		}

		DbgPrint("[AC] Address:        %p \n", addr);
		DbgPrint("[AC] ImageBase Start %d: %p \n", count, info->ImageBase);
		DbgPrint("[AC] ImageBase End   %d: %p \n", count, (PVOID)((SIZE_T)info->ImageBase + info->ImageSize));
		DbgPrint("[AC] ImageBase Diff  %d: %zu \n", count, (SIZE_T)((SIZE_T)info->ImageBase - (SIZE_T)addr));
		DbgPrint("[AC] -----------------------\n");

		count++;
	}
	KeReleaseSpinLock(&g_ImageListLock, oldIrql);
	DbgPrint("[AC] count: %d", count);
	return FALSE;
}