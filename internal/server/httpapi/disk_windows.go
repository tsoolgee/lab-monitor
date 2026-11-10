//go:build windows

package httpapi

import "golang.org/x/sys/windows"

func diskSpace(dir string) (free, total int64) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, 0
	}
	var avail, tot, fr uint64
	if windows.GetDiskFreeSpaceEx(p, &avail, &tot, &fr) != nil {
		return 0, 0
	}
	return int64(avail), int64(tot)
}
