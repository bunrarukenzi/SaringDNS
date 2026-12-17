package fsutil

// Lock mengambil lock eksklusif antar-proses (flock) pada path, menunggu
// bila dipegang proses lain. Panggil fungsi kembalian untuk melepas.
func Lock(path string) (func(), error) { return lock(path, true) }

// TryLock seperti Lock tetapi langsung mengembalikan ErrLocked bila sibuk.
func TryLock(path string) (func(), error) { return lock(path, false) }
