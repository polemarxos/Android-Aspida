// Command libaspida is the native library of the Aspida Android app (built with
// -buildmode=c-shared). jni.c connects it to com.polemarxos.aspida.engine.Native.
package main

/*
#include <stdlib.h>
extern int aspida_uid_of(int proto, void *src, int srclen, int sport, void *dst, int dstlen, int dport);
*/
import "C"

import (
	"net/netip"
	"unsafe"

	"github.com/polemarxos/aspida/native/engine"
)

func main() {}

func init() {
	engine.SetUIDFunc(func(proto int, src, dst netip.AddrPort) int {
		s := src.Addr().AsSlice()
		d := dst.Addr().AsSlice()
		if len(s) == 0 || len(d) == 0 {
			return -1
		}
		return int(C.aspida_uid_of(C.int(proto),
			unsafe.Pointer(&s[0]), C.int(len(s)), C.int(src.Port()),
			unsafe.Pointer(&d[0]), C.int(len(d)), C.int(dst.Port())))
	})
}

func cstr(s string) *C.char { return C.CString(s) }

//export aspidaStart
func aspidaStart(fd C.int, mtu C.int, wg *C.char, v6 C.int) *C.char {
	if err := engine.Start(int(fd), int(mtu), C.GoString(wg), v6 != 0); err != nil {
		return cstr(err.Error())
	}
	return cstr("")
}

//export aspidaStop
func aspidaStop() { engine.Stop() }

//export aspidaSetOptions
func aspidaSetOptions(js *C.char) *C.char {
	if err := engine.SetOptions(C.GoString(js)); err != nil {
		return cstr(err.Error())
	}
	return cstr("")
}

//export aspidaSetRules
func aspidaSetRules(js *C.char) *C.char {
	if err := engine.SetRules(C.GoString(js)); err != nil {
		return cstr(err.Error())
	}
	return cstr("")
}

//export aspidaSetRoutes
func aspidaSetRoutes(js *C.char) *C.char {
	if err := engine.SetRoutes(C.GoString(js)); err != nil {
		return cstr(err.Error())
	}
	return cstr("")
}

//export aspidaLoadBlocklist
func aspidaLoadBlocklist(js *C.char) C.int {
	n, err := engine.LoadBlocklist(C.GoString(js))
	if err != nil {
		return -1
	}
	return C.int(n)
}

//export aspidaCountList
func aspidaCountList(path *C.char) C.int { return C.int(engine.CountList(C.GoString(path))) }

//export aspidaSetWifi
func aspidaSetWifi(wifi C.int) { engine.SetWifi(wifi != 0) }

//export aspidaEvents
func aspidaEvents(since C.longlong) *C.char { return cstr(engine.Events(int64(since))) }

//export aspidaStats
func aspidaStats() *C.char { return cstr(engine.Stats()) }

//export aspidaClearLog
func aspidaClearLog() { engine.ClearLog() }

//export aspidaResetStats
func aspidaResetStats() { engine.ResetStats() }

//export aspidaRestoreStats
func aspidaRestoreStats(js *C.char) C.int {
	if engine.RestoreStats(C.GoString(js)) != nil {
		return 0
	}
	return 1
}

//export aspidaWgStatus
func aspidaWgStatus() *C.char { return cstr(engine.WGStatus()) }

//export aspidaWgNewPort
func aspidaWgNewPort() C.int {
	if engine.WGNewPort() {
		return 1
	}
	return 0
}

//export aspidaIsBlocked
func aspidaIsBlocked(name *C.char) C.int {
	if engine.Blocked(C.GoString(name)) {
		return 1
	}
	return 0
}

//export aspidaDiagnostics
func aspidaDiagnostics() *C.char { return cstr(engine.Diagnostics()) }

//export aspidaNewCA
func aspidaNewCA() *C.char {
	s, err := engine.NewCA()
	if err != nil {
		return cstr("")
	}
	return cstr(s)
}

//export aspidaSetHTTPS
func aspidaSetHTTPS(js *C.char) *C.char {
	if err := engine.SetHTTPS(C.GoString(js)); err != nil {
		return cstr(err.Error())
	}
	return cstr("")
}

//export aspidaHTTPSStatus
func aspidaHTTPSStatus() *C.char { return cstr(engine.HTTPSStatus()) }
