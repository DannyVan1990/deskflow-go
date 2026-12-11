package input

type ScreenBounds struct {
	X int
	Y int
	W int
	H int
}

type EventHandler interface {
	OnLocalMouseMove(x, y, dx, dy int, bounds ScreenBounds) bool
	OnLocalMouseButton(button uint8, down bool) bool
	OnLocalMouseWheel(dx, dy int32) bool
	OnLocalKey(keyCode uint16, modifiers uint16, down bool) bool
	OnLocalForceReturn()
}

type Engine interface {
	CheckPermissions() (bool, string)
	GetScreenBounds() ScreenBounds
	StartCapture(handler EventHandler) error
	StopCapture()
	SetRemoteActive(active bool)
	SetCursorVisible(visible bool)
	InjectMouseMove(normX, normY float64)
	InjectMouseButton(button uint8, down bool)
	InjectMouseWheel(dx, dy int32)
	InjectKey(keyCode uint16, modifiers uint16, down bool)
}
