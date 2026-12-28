//go:build !darwin && !linux

package proc

func Args(int) ([]string, error) { return nil, ErrNotAllowed }

func Parent(int) (int, error) { return 0, ErrNotAllowed }

func Env(int) ([]string, error) { return nil, ErrNotAllowed }

func UID(int) (int, error) { return 0, ErrNotAllowed }

func started(int) (int64, error) { return 0, ErrNotAllowed }
