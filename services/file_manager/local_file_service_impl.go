package file_manager

import (
	"errors"
	"go-va-continous-scanner/logger"
	"io"
	"os"
)

type LocalFileServiceImpl struct {
	LocalPath string
}

func (l LocalFileServiceImpl) SaveFile(object *os.File, ext string) (string, error) {
	uniqueName := objectName(ext)
	file, err := os.Create(l.LocalPath + "/" + uniqueName)
	if err != nil {
		return "", err
	}
	defer file.Close() // Assicurati di chiudere il file
	_, err = io.Copy(file, object)
	if err != nil {
		return "", err
	}
	err = file.Sync()
	if err != nil {
		return "", err
	}
	return uniqueName, nil
}

func (l LocalFileServiceImpl) SaveStream(object io.Reader, size int64, ext string) (string, error) {
	uniqueName := objectName(ext)
	file, err := os.Create(l.LocalPath + "/" + uniqueName)
	if err != nil {
		return "", err
	}
	defer file.Close() // Assicurati di chiudere il file
	sizeWritten, err := io.Copy(file, object)
	if err != nil {
		return "", err
	}
	if sizeWritten != size {
		err = os.Remove(l.LocalPath + "/" + uniqueName)
		if err != nil {
			return "", err
		}
		return "", errors.New("file size mismatch")
	}
	err = file.Sync()
	if err != nil {
		return "", err
	}
	return uniqueName, nil
}

func (l LocalFileServiceImpl) RemoveFile(objName string) bool {
	err := os.Remove(l.LocalPath + "/" + objName)
	if err != nil {
		logger.LogErrorWithLine(err, "error removing file")
		return false
	}
	return true
}

func (l LocalFileServiceImpl) GetFile(objName string) (io.ReadCloser, error) {
	open, err := os.Open(l.LocalPath + "/" + objName)
	if err != nil {
		return nil, err
	}
	return open, nil
}

func (l LocalFileServiceImpl) GetAbsoluteFilePath(objName string) (string, error) {
	return l.LocalPath + "/" + objName, nil
}

func NewLocalFileServiceImpl(localPath string) FileService {
	return &LocalFileServiceImpl{
		LocalPath: localPath,
	}
}
