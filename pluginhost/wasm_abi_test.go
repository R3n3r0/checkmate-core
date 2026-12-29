package pluginhost

import "testing"

func TestSpacchetta(t *testing.T) {
	casi := []struct {
		packed    uint64
		ptr, lung uint32
	}{
		{0, 0, 0},
		{(uint64(1) << 32) | 5, 1, 5},
		{(uint64(0x12345678) << 32) | 0x9abcdef0, 0x12345678, 0x9abcdef0},
		{uint64(0xffffffff) << 32, 0xffffffff, 0},
	}
	for _, c := range casi {
		ptr, lung := spacchetta(c.packed)
		if ptr != c.ptr || lung != c.lung {
			t.Errorf("spacchetta(%#x) = (%#x,%#x), atteso (%#x,%#x)", c.packed, ptr, lung, c.ptr, c.lung)
		}
	}
}
