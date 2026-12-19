package main

import (
	"encoding/base64"
	"io"
	"os"

	"hvpn/catalog"
)

const databaseLimit = 100 << 20

var requiredSets = map[string]string{"geoip": "ru", "geosite": "category-ru"}

// The caller selects a fresh private directory as cwd for each authenticated
// import. Never use archive keys as paths or overwrite live data at preview.
func stageDatabases(files map[string][]byte) error {
	if len(files) != len(requiredSets) {
		return badArchive
	}
	for kind, tag := range requiredSets {
		data := files[kind+".dat"]
		if len(data) == 0 || len(data) > databaseLimit {
			return badArchive
		}
		if _, err := catalog.GeoSet(data, kind, tag); err != nil {
			return badArchive
		}
	}
	for kind := range requiredSets {
		name := kind + ".dat"
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(files[name])
		if err == nil {
			err = f.Sync()
		}
		closed := f.Close()
		if err != nil || closed != nil {
			return badArchive
		}
	}
	return nil
}

func readDatabases() (map[string][]byte, error) {
	files := map[string][]byte{}
	total := 0
	for kind, tag := range requiredSets {
		name := kind + ".dat"
		info, err := os.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > databaseLimit {
			return nil, badArchive
		}
		total += base64.StdEncoding.EncodedLen(int(info.Size()))
		if total > transferLimit {
			return nil, badArchive
		}
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(f, databaseLimit+1))
		f.Close()
		if err != nil || len(data) > databaseLimit {
			return nil, badArchive
		}
		if _, err = catalog.GeoSet(data, kind, tag); err != nil {
			return nil, badArchive
		}
		files[name] = data
	}
	return files, nil
}
