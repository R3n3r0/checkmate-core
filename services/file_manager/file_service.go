package file_manager

import (
	"errors"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"go-va-continous-scanner/helper"
	"go-va-continous-scanner/logger"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// FileService astrae lo storage dei binari dei plugin: locale o S3/minio.
//
// ext è l'estensione da dare all'oggetto salvato (".so" per una libreria
// nativa, "" per un eseguibile). Non è un dettaglio cosmetico: il seed dei
// plugin distingue il runtime proprio dall'estensione ".so", quindi salvare un
// eseguibile subprocess con quel suffisso lo farebbe caricare in-process come
// plugin fidato.
type FileService interface {
	SaveFile(object *os.File, ext string) (string, error)
	SaveStream(object io.Reader, size int64, ext string) (string, error)
	RemoveFile(objName string) bool
	GetFile(objName string) (io.ReadCloser, error)
	GetAbsoluteFilePath(objName string) (string, error)
}

// objectName costruisce il nome univoco dell'oggetto, normalizzando
// l'estensione richiesta.
func objectName(ext string) string {
	if ext != "" && !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	return helper.UniqueString(25) + ext
}

func NewFileService() FileService {
	fileStorageType := helper.GetEnvOrDefault("FILE_STORAGE_TYPE", "local")
	switch fileStorageType {
	case "local":
		return NewLocalFileServiceImpl(helper.GetEnvOrDefault("LOCAL_PATH_STORAGE", "/app/data/").(string))
	case "s3":
		endpoint := helper.GetEnv("MINIO_ENDPOINT")
		accessKeyID := helper.GetEnv("MINIO_ACCESS_KEY")
		secretAccessKey := helper.GetEnv("MINIO_SECRET_KEY")
		useSSL, _ := strconv.ParseBool(helper.GetEnv("USE_SSL"))
		minioClient, err := minio.New(endpoint, &minio.Options{
			Creds:  credentials.NewStaticV4(accessKeyID, secretAccessKey, ""),
			Secure: useSSL,
		})
		if err != nil {
			logger.LogErrorAndBlock(err, "connessione a minio fallita")
		}
		cancelFn, err := minioClient.HealthCheck(5 * time.Second)
		if err == nil {
			defer cancelFn()
		}
		if minioClient.IsOffline() {
			logger.LogErrorAndBlock(errors.New("minio is offline"), "storage S3 non raggiungibile")
		}
		minioService := NewMinioServiceImpl(minioClient)
		bucketName := helper.GetEnv("MINIO_BUCKET")
		s3Service := NewS3FileServiceImpl(minioService, bucketName,
			helper.GetEnvOrDefault("LOCAL_PATH_STORAGE", "/app/data/").(string))
		return s3Service

	default:
		return NewLocalFileServiceImpl(helper.GetEnvOrDefault("LOCAL_PATH_STORAGE", "/app/data/").(string))
	}
}
