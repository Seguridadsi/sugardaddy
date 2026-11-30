//go:build !linux

package conexiones

// Fuera de Linux (el banco de desarrollo en un Mac) no hay conntrack: nada se confirma.
func volcarNetlink() ([]conexion, error) { return nil, ErrNoAccesible }

func volcarProc() ([]conexion, error) { return nil, ErrNoAccesible }
