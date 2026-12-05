package nfs

import (
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unsafe"
)

// Round 9, item 1: the table keeps a fixed-size digest, never the caller's bytes.
func TestTransientKeyIsFixedSize(t *testing.T) {
	small := keyOf(1, "/f")
	huge := keyOf(1, strings.Repeat("n", 1<<20))
	if unsafe.Sizeof(small) != unsafe.Sizeof(huge) {
		t.Fatal("keys differ in size")
	}
	// No field of the key may be a string, slice or pointer: those can hold
	// unbounded bytes outside the struct.
	rt := reflect.TypeOf(small)
	for i := 0; i < rt.NumField(); i++ {
		switch rt.Field(i).Type.Kind() {
		case reflect.String, reflect.Slice, reflect.Pointer, reflect.Map, reflect.Interface:
			t.Errorf("field %s can hold unbounded bytes", rt.Field(i).Name)
		}
	}
	if keyOf(1, "/f") != small || keyOf(2, "/f") == small || keyOf(1, "/g") == small {
		t.Error("the key does not tell objects apart")
	}
}

// A table full of 1 MiB names holds a bounded number of bytes.
func TestTransientTableBytesStayBounded(t *testing.T) {
	var tr transients
	name := strings.Repeat("n", 1<<16)
	for i := 0; i < transientMax; i++ {
		tr.failing(1, name+strconv.Itoa(i))
	}
	per := unsafe.Sizeof(transientKey{}) + unsafe.Sizeof(transientSpan{})
	if got := uintptr(len(tr.since)) * per; got > 1<<20 {
		t.Errorf("%d entries hold %d bytes", len(tr.since), got)
	}
}
