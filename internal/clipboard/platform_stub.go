//go:build (!darwin && !windows) || (darwin && !cgo)

package clipboard

func platformChangeCount() int64 { return 0 }

func ReadPlatform(allowPNG bool, maxBytes int) (Item, bool, error) {
	return Item{}, false, nil
}

func WritePlatform(item Item) error {
	return nil
}
