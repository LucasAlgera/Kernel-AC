/*
This file mostly contains I/O handling, though some smaller Anti Cheat tasks also get done here:
- walking process list 
- scanning code mapping
- handling process launching
- reporting AC status
*/

#include "io.h"
#include "callbacks.h"
#include "hashing.h"
#include "moufltr.h"
#include "proc.h"
#include "hid.h"
#include "driver_monitor.h"
#include <kbdmou.h> 

#define IOCTL_NOTIFY_DRIVER_PROCESS_TERMINATE	CTL_CODE(FILE_DEVICE_UNKNOWN, 0x20001, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_NOTIFY_DRIVER_PROCESS_LAUNCH		CTL_CODE(FILE_DEVICE_UNKNOWN, 0x20002, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_SNAPSHOT_HASH_TEXT_SECTION		CTL_CODE(FILE_DEVICE_UNKNOWN, 0x20003, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_GAME_REGISTERED_CLICK				CTL_CODE(FILE_DEVICE_UNKNOWN, 0x20004, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define IOCTL_RUNTIME_VALIDATION				CTL_CODE(FILE_DEVICE_UNKNOWN, 0x20005, METHOD_BUFFERED, FILE_WRITE_ACCESS)

// Does the user-mode service requesting driver access need to be cryptographically verified?
// #define VERIFY_SERVICE_MODULE 

NTSTATUS DispatchDeviceControl(DEVICE_OBJECT* DeviceObject, IRP* Irp)
/*
IOCTL dispatcher for user-mode commands. 

Used by: 
	- Deviceless driver
	- Filter driver ?
*/
{
	// Is the IRP for the Anti Cheat driver?
	if (IsACDevice(DeviceObject))
	{
		PIO_STACK_LOCATION irpSp;
		ULONG IOCTL_CODE = 0;
		NTSTATUS status = STATUS_UNSUCCESSFUL;

		// Dynamic checking whether the caller has the specified rights.
		status = IoValidateDeviceIoControlAccess(Irp, FILE_WRITE_ACCESS);
		if (status == STATUS_ACCESS_DENIED || status == STATUS_INVALID_PARAMETER)
		{
			Irp->IoStatus.Status = status;
			Irp->IoStatus.Information = 0;
			IoCompleteRequest(Irp, IO_NO_INCREMENT);
			return status;
		}

		irpSp = IoGetCurrentIrpStackLocation(Irp);
		IOCTL_CODE = irpSp->Parameters.DeviceIoControl.IoControlCode;

		switch (IOCTL_CODE)
		{
		case IOCTL_NOTIFY_DRIVER_PROCESS_TERMINATE:
			DbgPrint("[AC] Process Terminated");
			break;

		case IOCTL_NOTIFY_DRIVER_PROCESS_LAUNCH:
			status = HandleProcessLaunch(Irp);
			DbgPrint("[AC] Process Launched");
			break;

		case IOCTL_SNAPSHOT_HASH_TEXT_SECTION:
			status = TakeHashSnapshot(DeviceObject, Irp);
			break;

		case IOCTL_GAME_REGISTERED_CLICK:
			HandleGameMouseClick();
			status = STATUS_SUCCESS;
			break;

		case IOCTL_RUNTIME_VALIDATION:
			status = RuntimeValidations(DeviceObject, Irp);
			goto end;
			break;
		}

		Irp->IoStatus.Status = status;
		Irp->IoStatus.Information = 0;
		IoCompleteRequest(Irp, IO_NO_INCREMENT);

end:
		return status;
	}
	else
	{
		return PassIRP(DeviceObject, Irp);
	}
}

NTSTATUS InternalDispatchDeviceControl(DEVICE_OBJECT* DeviceObject, IRP* Irp)
/*
IOCTL dispatcher for driver-to-driver commands.
 
Used by:
	- Filter driver
*/
{
	PIO_STACK_LOCATION irpSp;
	ULONG IOCTL_CODE = 0;

	irpSp = IoGetCurrentIrpStackLocation(Irp);
	IOCTL_CODE = irpSp->Parameters.DeviceIoControl.IoControlCode;
	switch (IOCTL_CODE)
	{
	case IOCTL_INTERNAL_MOUSE_CONNECT:
	{
		PCONNECT_DATA connectData =
			(PCONNECT_DATA)irpSp->Parameters.DeviceIoControl.Type3InputBuffer;

		if (connectData == NULL || connectData->ClassService == NULL) 
		{
			Irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
			Irp->IoStatus.Information = 0;
			IoCompleteRequest(Irp, IO_NO_INCREMENT);
			return STATUS_INVALID_PARAMETER;
		}

		((PFDEVICE_EXTENSION)DeviceObject->DeviceExtension)->UpperConnectData = *connectData;

		connectData->ClassService = (PVOID)MouseCallback;
		connectData->ClassDeviceObject = DeviceObject;

		break;
	}
	}
	return PassIRP(DeviceObject, Irp);
}

NTSTATUS CreateCloseHandler(DEVICE_OBJECT* DeviceObject, IRP* Irp)
/*
Generic cleanup/pass along function

Used by:
	- Deviceless driver
	- Filter driver
*/
{
	
	// Is the IRP for the Anti Cheat driver?
	if (IsACDevice(DeviceObject))
	{
#ifdef VERIFY_SERVICE_MODULE
		PEPROCESS pPObj = PsGetCurrentProcess();

		NTSTATUS status = ValidateFileSignature(pPObj);
#else
		NTSTATUS status = STATUS_SUCCESS;
#endif // VERIFY_SERVICE_MODULE

		Irp->IoStatus.Status = status;
		Irp->IoStatus.Information = 0;
		IoCompleteRequest(Irp, IO_NO_INCREMENT);

		return status;
	}
	else
	{
		IoSkipCurrentIrpStackLocation(Irp);
		PFDEVICE_EXTENSION devExt = (PFDEVICE_EXTENSION)DeviceObject->DeviceExtension;
		return IoCallDriver(devExt->NextLowerDeviceObject, Irp);
	}
}

NTSTATUS RuntimeValidations(DEVICE_OBJECT* DeviceObject, IRP* Irp)
{
	UNREFERENCED_PARAMETER(DeviceObject);

	PIO_STACK_LOCATION irpSp = IoGetCurrentIrpStackLocation(Irp);

	ULONG inBufferLength = irpSp->Parameters.DeviceIoControl.InputBufferLength;
	PVOID lpBufferIn = Irp->AssociatedIrp.SystemBuffer;
	NTSTATUS status = STATUS_UNSUCCESSFUL;

	Report report = { 0 };

	if (inBufferLength != sizeof(RuntimeValidators))
	{
		return STATUS_UNSUCCESSFUL;
	}

	RuntimeValidators validationMask = *(RuntimeValidators*)lpBufferIn;

	if (validationMask & VERIFY_SNAPSHOT_HASH)
	{
		status = VerifyHashSnapshot(&report);
	}
	if (validationMask & WALK_PROCESS_LIST)
	{
		status = WalkProcessList(&report);
	}
	if (validationMask & SCAN_FOR_MANUALLY_MAPPED_CODE)
	{
		status = ScanManuallyMappedCode(&report);
	}
	if (validationMask & CHECK_HWBP)
	{
		status = ScanThreadsForHWBP(&report);
	}
	if (validationMask & ENUMERATE_USB_HUB)
	{
		status = EnumerateUsbHub(&report);
	}
	if (validationMask & SCAN_USED_COM_PORTS)
	{
		status = ScanComPorts(&report);
	}
	if (validationMask & SCAN_DETECTED_HYPERVISOR)
	{
		status = GetDriverMonitorReport(&report);
	}
	if (validationMask & GET_CURRENT_STATUS) // Always last
	{
		ULONG buffOutLength = irpSp->Parameters.DeviceIoControl.OutputBufferLength;
		PVOID buffOut = Irp->AssociatedIrp.SystemBuffer;

		if (buffOutLength < sizeof(report)) goto end;

		report.SuccessfulReport = TRUE;
		RtlCopyMemory(buffOut, &report, sizeof(report));
		status = STATUS_SUCCESS;

		Irp->IoStatus.Status = status;
		Irp->IoStatus.Information = sizeof(report);
		IoCompleteRequest(Irp, IO_NO_INCREMENT);

		return status;
	}
	
end:
	Irp->IoStatus.Status = status;
	Irp->IoStatus.Information = 0;
	IoCompleteRequest(Irp, IO_NO_INCREMENT);

	return status;
}

NTSTATUS ValidateFileSignature(_In_ PEPROCESS pPObj)
/*
This function is a PoC, it validates the hash of the file requesting a handle to the anti cheat driver

- It is currently able to calculate the SHA-256 hash of the requestee
- The actual validation is not done (yet), this would either happen with regular windows signature validation (ci.dll) 
or the hashes would be validated server-sided. 
*/

{
    HANDLE hProcess = NULL;

	NTSTATUS status = ObOpenObjectByPointer(pPObj, OBJ_KERNEL_HANDLE, NULL, 
		PROCESS_ALL_ACCESS, *PsProcessType, KernelMode, &hProcess
    );

    if (NT_SUCCESS(status) && hProcess != NULL) 
	{
		// First, get full file name..

		ULONG size = 0;
		status = ZwQueryInformationProcess(hProcess, ProcessImageFileName, NULL, 0, &size);

		if (status != STATUS_INFO_LENGTH_MISMATCH || size == 0)
		{
			ZwClose(hProcess);
			return status;
		}

		PVOID namebuff = ExAllocatePool2(POOL_FLAG_PAGED, size, 'htap'); // path
		if (namebuff != NULL)
		{
			status = ZwQueryInformationProcess(hProcess, ProcessImageFileName, namebuff, size, &size);

			if (NT_SUCCESS(status)) 
			{
				OBJECT_ATTRIBUTES objectAttributes = { 0 };
				HANDLE fileHandle;
				IO_STATUS_BLOCK ioStatusBlock;


				// Second, get the file attributes (mostly filesize)

				PUNICODE_STRING imageName = (PUNICODE_STRING)namebuff;

				InitializeObjectAttributes(&objectAttributes, imageName,
					OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
					NULL, NULL);

				ZwOpenFile(&fileHandle, GENERIC_READ, &objectAttributes, 
					&ioStatusBlock, FILE_SHARE_READ, FILE_NON_DIRECTORY_FILE);

				FILE_STANDARD_INFORMATION fsi = { 0 };
				ZwQueryInformationFile(fileHandle, &ioStatusBlock, &fsi, 
					sizeof(FILE_STANDARD_INFORMATION), FileStandardInformation);

				ULONG fileSize = (ULONG)fsi.EndOfFile.QuadPart;


				// Third, allocate memory for file
				PUCHAR filebuff = (PUCHAR)ExAllocatePool2(POOL_FLAG_PAGED, (SIZE_T)fileSize + 1, 'elif');
				if (!filebuff) { ZwClose(fileHandle); return STATUS_INSUFFICIENT_RESOURCES; }

				status = ZwReadFile(fileHandle, NULL, NULL, NULL,
					&ioStatusBlock, filebuff, fileSize, NULL, NULL);
				if (NT_SUCCESS(status))
					filebuff[ioStatusBlock.Information] = '\0';


				// Finally, calculate SHA-256 hash and validate the signature

				unsigned char hash[32];
				ComputeSHA256(filebuff, fileSize, hash);

				// CiQueryImageSignature();
				// Or this happens server sided?

				ExFreePoolWithTag(filebuff, 'elif');
				ZwClose(fileHandle);
			}

			ExFreePoolWithTag(namebuff, 'htap');
		}
		
		ZwClose(hProcess);
    }
    return status;
}
