//go:build (!darwin && !windows) || (darwin && !cgo)

package input

type stubEngine struct{}

func NewEngine() Engine                                                      { return &stubEngine{} }
func (e *stubEngine) CheckPermissions() (bool, string)                       { return true, "stub input engine" }
func (e *stubEngine) GetScreenBounds() ScreenBounds                          { return ScreenBounds{W: 1920, H: 1080} }
func (e *stubEngine) StartCapture(handler EventHandler) error                { return nil }
func (e *stubEngine) StopCapture()                                           {}
func (e *stubEngine) SetRemoteActive(active bool)                            {}
func (e *stubEngine) SetCursorVisible(visible bool)                          {}
func (e *stubEngine) InjectMouseMove(normX, normY float64)                   {}
func (e *stubEngine) InjectMouseButton(button uint8, down bool)              {}
func (e *stubEngine) InjectMouseWheel(dx, dy int32)                          {}
func (e *stubEngine) InjectKey(keyCode uint16, modifiers uint16, down bool)  {}
