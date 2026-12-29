package file_manager

import (
	"errors"
	"io"
	"os"
	"strings"
)

type S3FileServiceImpl struct {
	MinioService MinioService
	BucketName   string
	LocalPath    string
}

func (m S3FileServiceImpl) GetAbsoluteFilePath(objName string) (string, error) {
	mi, err := m.MinioService.GetFile(m.BucketName, objName)
	if err != nil {
		return "", err
	}
	localFile, err := os.Create(m.LocalPath + "/" + objName)
	if err != nil {
		return "", err
	}
	defer localFile.Close()
	_, err = io.Copy(localFile, mi)
	if err != nil {
		return "", err
	}
	return m.LocalPath + "/" + objName, nil

}

func (m S3FileServiceImpl) GetFile(objName string) (io.ReadCloser, error) {
	mi, err := m.MinioService.GetFile(m.BucketName, objName)
	return mi, err
}

func (m S3FileServiceImpl) SaveFile(object *os.File, ext string) (string, error) {
	uniqueName := objectName(ext)
	ok := m.MinioService.SaveFile(m.BucketName, object, uniqueName)
	if ok {

		return uniqueName, nil
	}

	return "", errors.New("error save file ")
}

func (m S3FileServiceImpl) SaveStream(object io.Reader, size int64, ext string) (string, error) {
	uniqueName := objectName(ext)
	ok := m.MinioService.SaveStream(m.BucketName, object, size, uniqueName)
	if ok {
		return uniqueName, nil
	}

	return "", errors.New("error save file ")
}

func (m S3FileServiceImpl) RemoveFile(objName string) bool {
	if m.BucketName != "" {
		if strings.Index(objName, "http://") == 0 || strings.Index(objName, "https://") == 0 {
			objNameLength := len(objName)
			index1 := strings.Index(objName, m.BucketName) + len(m.BucketName) + 1
			index2 := strings.Index(objName, "?")
			if index2 == -1 {
				index2 = objNameLength
			}
			if index1 > 0 && index1 < objNameLength && index2 > index1 && index2 <= objNameLength {
				objName = objName[index1:index2]
			}
		}

		return m.MinioService.RemoveFile(m.BucketName, objName)
	}

	return false
}

func NewS3FileServiceImpl(minioService MinioService, bucketName string, localPath string) FileService {
	return &S3FileServiceImpl{
		MinioService: minioService,
		BucketName:   bucketName,
		LocalPath:    localPath,
	}
}
