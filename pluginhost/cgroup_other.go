//go:build !linux

package pluginhost

import "os/exec"

// pluginCgroup esiste solo su Linux: altrove CgroupParent è ignorato.
type pluginCgroup struct{}

func attachCgroup(*exec.Cmd, Limits) (*pluginCgroup, error) { return nil, nil }

func (*pluginCgroup) started() {}
func (*pluginCgroup) remove()  {}
