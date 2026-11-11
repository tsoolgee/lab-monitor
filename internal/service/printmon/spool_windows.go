//go:build windows

package printmon

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	winspool       = windows.NewLazySystemDLL("winspool.drv")
	pEnumPrintersW = winspool.NewProc("EnumPrintersW")
	pOpenPrinterW  = winspool.NewProc("OpenPrinterW")
	pClosePrinter  = winspool.NewProc("ClosePrinter")
	pEnumJobsW     = winspool.NewProc("EnumJobsW")
	pSetJobW       = winspool.NewProc("SetJobW")
)

const (
	printerEnumLocal       = 0x2
	printerEnumConnections = 0x4
	jobControlPause        = 1
	jobControlResume       = 2
	jobControlDelete       = 5
	dmColorColor           = 2
)

// printerInfo4 is PRINTER_INFO_4W.
type printerInfo4 struct {
	PrinterName *uint16
	ServerName  *uint16
	Attributes  uint32
}

// jobInfo2 is JOB_INFO_2W.
type jobInfo2 struct {
	JobID              uint32
	PrinterName        *uint16
	MachineName        *uint16
	UserName           *uint16
	Document           *uint16
	NotifyName         *uint16
	Datatype           *uint16
	PrintProcessor     *uint16
	Parameters         *uint16
	DriverName         *uint16
	DevMode            *[96]byte // DEVMODEW (only the start is read)
	StatusText         *uint16
	SecurityDescriptor uintptr
	Status             uint32
	Priority           uint32
	Position           uint32
	StartTime          uint32
	UntilTime          uint32
	TotalPages         uint32
	Size               uint32
	Submitted          [8]uint16 // SYSTEMTIME
	Time               uint32
	PagesPrinted       uint32
}

// Winspool is the real spooler.
type Winspool struct{}

func utf16(p *uint16) string {
	if p == nil {
		return ""
	}
	return windows.UTF16PtrToString(p)
}

func printers() ([]string, error) {
	var need, n uint32
	flags := uintptr(printerEnumLocal | printerEnumConnections)
	pEnumPrintersW.Call(flags, 0, 4, 0, 0, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
	if need == 0 {
		return nil, nil
	}
	buf := make([]byte, need)
	r, _, err := pEnumPrintersW.Call(flags, 0, 4, uintptr(unsafe.Pointer(&buf[0])), uintptr(need),
		uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
	if r == 0 {
		return nil, fmt.Errorf("EnumPrinters: %w", err)
	}
	infos := unsafe.Slice((*printerInfo4)(unsafe.Pointer(&buf[0])), n)
	var out []string
	for _, p := range infos {
		out = append(out, utf16(p.PrinterName))
	}
	return out, nil
}

func open(printer string) (uintptr, error) {
	name, err := windows.UTF16PtrFromString(printer)
	if err != nil {
		return 0, err
	}
	var h uintptr
	r, _, e := pOpenPrinterW.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&h)), 0)
	if r == 0 {
		return 0, fmt.Errorf("OpenPrinter %s: %w", printer, e)
	}
	return h, nil
}

// Jobs lists the jobs of every local queue (and printer connections).
func (Winspool) Jobs() ([]Job, error) {
	ps, err := printers()
	if err != nil {
		return nil, err
	}
	var out []Job
	for _, p := range ps {
		h, err := open(p)
		if err != nil {
			continue
		}
		var need, n uint32
		pEnumJobsW.Call(h, 0, 255, 2, 0, 0, uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
		if need > 0 {
			buf := make([]byte, need)
			r, _, _ := pEnumJobsW.Call(h, 0, 255, 2, uintptr(unsafe.Pointer(&buf[0])), uintptr(need),
				uintptr(unsafe.Pointer(&need)), uintptr(unsafe.Pointer(&n)))
			if r != 0 && n > 0 {
				for _, j := range unsafe.Slice((*jobInfo2)(unsafe.Pointer(&buf[0])), n) {
					job := Job{Printer: p, ID: j.JobID, User: utf16(j.UserName), Document: utf16(j.Document),
						Status: j.Status, Pages: int(j.TotalPages), Copies: 1,
						Submitted: fmt.Sprint(j.Submitted)}
					if dm := j.DevMode; dm != nil {
						// DEVMODEW: dmCopies at offset 86, dmColor at 92 (after the 64-byte device name)
						if c := int(int16(uint16(dm[86]) | uint16(dm[87])<<8)); c > 0 && c < 1000 {
							job.Copies = c
						}
						job.Color = int16(uint16(dm[92])|uint16(dm[93])<<8) == dmColorColor
					}
					out = append(out, job)
				}
			}
		}
		pClosePrinter.Call(h)
	}
	return out, nil
}

func setJob(printer string, id uint32, cmd uintptr) error {
	h, err := open(printer)
	if err != nil {
		return err
	}
	defer pClosePrinter.Call(h)
	r, _, e := pSetJobW.Call(h, uintptr(id), 0, 0, cmd)
	if r == 0 {
		return fmt.Errorf("SetJob %s/%d: %w", printer, id, e)
	}
	return nil
}

func (Winspool) Pause(p string, id uint32) error  { return setJob(p, id, jobControlPause) }
func (Winspool) Resume(p string, id uint32) error { return setJob(p, id, jobControlResume) }
func (Winspool) Delete(p string, id uint32) error { return setJob(p, id, jobControlDelete) }
