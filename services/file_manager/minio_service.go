package file_manager

import (
	"io"
	"os"

	"github.com/minio/minio-go/v7"
)

type MinioService interface {
	SaveFile(bucketName string, object *os.File, objName string) bool
	SaveStream(bucketName string, object io.Reader, size int64, objName string) bool
	GetFile(bucketName string, objName string) (*minio.Object, error)
	CreatePresignedUrl(bucketName string, objName string) (string, error)
	GetUrl(bucketName string, objName string) string
	CreateBucket(bucketName string) error
	ExistBucket(bucketName string) (bool, error)
	RemoveFile(bucketName string, objName string) bool
	GetSignedUrl(bucketName string, objName string) string
}
