#include "common.h"
#include "driver_monitor.h"

LIST_ENTRY g_ImageList;
KSPIN_LOCK  g_ImageListLock;

PVOID g_BootCallbackHandle = NULL;
BOOLEAN g_InitFinished = FALSE;

DM_REPORT g_DriverMonitorReport = { 0 };

#define HYPERVISOR_DRIVERS 12
// These drivers are only loaded inside of running VMs
WCHAR g_HypervisorDrivers[HYPERVISOR_DRIVERS][256] =
{
	L"VBoxMouse.sys",	// VirtualBox
	L"VBoxGuest.sys",
	L"VBoxSup.sys",
	L"VBoxSF.sys",
	L"vmmouse.sys",		// VMware
	L"vmhgfs.sys",
	L"vm3dmp.sys",
	L"balloon.sys",		// VirtIO
	L"balloon.sys",
	L"vioscsi.sys",
	L"vmbus.sys",		// Hyper-V
	L"storvsc.sys",
	// more??
};

NTSTATUS RegisterImageMonitoring(BOOLEAN enableBootCallbacks)
{
	InitializeListHead(&g_ImageList);
	KeInitializeSpinLock(&g_ImageListLock);

	NTSTATUS status = PsSetLoadImageNotifyRoutine(&PloadImageNotifyRoutine);
	PreFillDriverList(); // Make sure we add already loaded drivers to our list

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

NTSTATUS PreFillDriverList()
{
	ULONG size = 0;
	NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, NULL, 0, &size);

	if (!NT_SUCCESS(status) && status != STATUS_INFO_LENGTH_MISMATCH) return status;

	if (size != 0)
	{
		PRTL_PROCESS_MODULES info = (PRTL_PROCESS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED, size, 'ofni');

		if (info == NULL)
			return STATUS_INSUFFICIENT_RESOURCES;

		status = ZwQuerySystemInformation(SystemModuleInformation, info, size, &size);
		
		if (!NT_SUCCESS(status))
		{
			ExFreePoolWithTag(info, 'ofni');
			return status;
		}


		KIRQL oldIrql;
		KeAcquireSpinLock(&g_ImageListLock, &oldIrql);
		for (ULONG i = 0; i < info->NumberOfModules; i++)
		{
			PDRIVER_INFO item = (PDRIVER_INFO)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(DRIVER_INFO), 'meti');
			if (!item)
				continue;

			RtlZeroMemory(item, sizeof(DRIVER_INFO));
			item->ImageBase = info->Modules[i].ImageBase;
			item->ImageSize = info->Modules[i].ImageSize;

			InsertHeadList(&g_ImageList, &item->ListEntry);


			// Hypervisor checks
			ANSI_STRING astr;
			RtlInitAnsiString(&astr, (PCSZ)info->Modules[i].FullPathName);

			UNICODE_STRING ustr = { 0 };
			NTSTATUS convStatus = RtlAnsiStringToUnicodeString(&ustr, &astr, TRUE);

			if (NT_SUCCESS(convStatus))
			{
				if(IsLoadedDriverHypervisor(&ustr))
				{
					g_DriverMonitorReport.FlaggedHypervisor = TRUE;
				}
				RtlFreeUnicodeString(&ustr);
			}
		}
		KeReleaseSpinLock(&g_ImageListLock, oldIrql);
	}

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
	if (ImageInfo == NULL)
		return;

	if (ImageInfo->ImageBase == NULL || ImageInfo->ImageSize == 0)
		return;

	// Hypervisor checks
	if (IsLoadedDriverHypervisor(FullImageName))
	{
		g_DriverMonitorReport.FlaggedHypervisor = TRUE;
	}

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

	for (PLIST_ENTRY entry = g_ImageList.Flink; entry != &g_ImageList; entry = entry->Flink)
	{
		PDRIVER_INFO info = CONTAINING_RECORD(entry, DRIVER_INFO, ListEntry);
		
		if (rawAddress >= (SIZE_T)info->ImageBase &&
			rawAddress < ((SIZE_T)info->ImageBase + info->ImageSize)) // Is the address inside of the image?
		{
			KeReleaseSpinLock(&g_ImageListLock, oldIrql);
			return TRUE;
		}
	}

	KeReleaseSpinLock(&g_ImageListLock, oldIrql);
	return FALSE;
}

BOOLEAN IsLoadedDriverHypervisor(PUNICODE_STRING FullPathName)
{
	if (FullPathName == NULL || FullPathName->Buffer == NULL || FullPathName->Length == 0)
		return FALSE;

	// Extract filename
	UNICODE_STRING fileName = *FullPathName;
	for (USHORT i = (FullPathName->Length / sizeof(WCHAR)); i > 0; i--)
	{
		if (FullPathName->Buffer[i - 1] == L'\\')
		{
			fileName.Buffer = &FullPathName->Buffer[i];
			fileName.Length = FullPathName->Length - (i * sizeof(WCHAR));
			fileName.MaximumLength = fileName.Length;
			break;
		}
	}

	for (ULONG i = 0; i < HYPERVISOR_DRIVERS; i++)
	{
		UNICODE_STRING driver;
		RtlInitUnicodeString(&driver, g_HypervisorDrivers[i]);

		if (driver.Length == 0)
			continue;

		if (RtlEqualUnicodeString(&fileName, &driver, TRUE)) 
			return TRUE;
	}

	return FALSE;
}

NTSTATUS GetDriverMonitorReport(PReport rp)
{
	rp->FlaggedHypervisorDriver = g_DriverMonitorReport.FlaggedHypervisor;
	return STATUS_SUCCESS;
}
