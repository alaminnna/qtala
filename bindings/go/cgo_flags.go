package qtala

/*
#cgo CFLAGS: -I${SRCDIR}/include
#cgo linux,amd64 LDFLAGS: -L${SRCDIR}/lib/linux-amd64 -lqtala_ffi -lm -lpthread -ldl
#cgo linux,arm64 LDFLAGS: -L${SRCDIR}/lib/linux-arm64 -lqtala_ffi -lm -lpthread -ldl
#cgo darwin,amd64 LDFLAGS: -L${SRCDIR}/lib/darwin-amd64 -lqtala_ffi -lm -lpthread
#cgo darwin,arm64 LDFLAGS: -L${SRCDIR}/lib/darwin-arm64 -lqtala_ffi -lm -lpthread
#cgo windows,amd64 LDFLAGS: -L${SRCDIR}/lib/windows-amd64 -lqtala_ffi -lws2_32 -lbcrypt -luserenv
#cgo windows,arm64 LDFLAGS: -L${SRCDIR}/lib/windows-arm64 -lqtala_ffi -lws2_32 -lbcrypt -luserenv
*/
import "C"
