package file_manager

import (
	"context"
	"fmt"
	"github.com/minio/minio-go/v7"
	"go-va-continous-scanner/logger"
	"io"
	"net/url"
	"os"
	"time"
)

type MinioServiceImpl struct {
	client *minio.Client
}

func (m MinioServiceImpl) GetSignedUrl(bucketName string, objName string) string {
	expiry := time.Duration(7 * 24 * time.Hour)
	reqParams := make(url.Values)
	presignedURL, err := m.client.PresignedGetObject(context.Background(), bucketName, objName, expiry, reqParams)
	if err != nil {
		return ""
	}
	return presignedURL.String()
}

func NewMinioServiceImpl(client *minio.Client) MinioService {
	return &MinioServiceImpl{
		client: client,
	}
}

func (m MinioServiceImpl) SaveFile(bucketName string, object *os.File, objName string) bool {
	// Get file size
	objectStat, err := object.Stat()
	if err != nil {
		logger.LogErrorWithLine(err, "error check file tu save")
		return false
	}

	// Check the bucket
	exists, err := m.ExistBucket(bucketName)
	if !exists {
		err := m.CreateBucket(bucketName)
		if err != nil {
			logger.LogErrorWithLine(err, "error create bucket ")

		}
	}

	// Send the file
	_, err = m.client.PutObject(context.Background(), bucketName, objName, object, objectStat.Size(),
		minio.PutObjectOptions{ContentType: "application/octet-stream"})
	if err != nil {
		logger.LogErrorWithLine(err, "error save file")

		return false
	}
	return true
}

func (m MinioServiceImpl) SaveStream(bucketName string, object io.Reader, size int64, objName string) bool {
	// Check the bucket
	exists, err := m.ExistBucket(bucketName)
	if !exists {
		err := m.CreateBucket(bucketName)
		if err != nil {
			logger.LogErrorWithLine(err, "error creation bucket")
			return false
		}
	}

	// Send the file
	_, err = m.client.PutObject(context.Background(), bucketName, objName, object, size,
		minio.PutObjectOptions{ContentType: "application/octet-stream"})
	if err != nil {
		logger.LogErrorWithLine(err, "error save file")

		return false
	}

	return true
}

func (m MinioServiceImpl) GetFile(bucketName string, objName string) (*minio.Object, error) {
	_, err := m.client.StatObject(context.Background(), bucketName, objName, minio.StatObjectOptions{})
	if err != nil {
		return nil, err
	}
	reader, err := m.client.GetObject(context.Background(), bucketName, objName, minio.GetObjectOptions{})
	if err != nil {
		logger.LogErrorWithLine(err, "error get file")

		return nil, err
	}
	//defer reader.Close()

	//localFile, err := os.Create("my-testfile")
	//if err != nil {
	//	log.Fatalln(err)
	//}
	//defer localFile.Close()
	//
	//stat, err := reader.Stat()
	//if err != nil {
	//	log.Fatalln(err)
	//}
	//
	//if _, err := io.CopyN(localFile, reader, stat.Size); err != nil {
	//	log.Fatalln(err)
	//}
	return reader, nil
}

func (m MinioServiceImpl) CreatePresignedUrl(bucketName string, objname string) (string, error) {
	reqParams := make(url.Values)
	prf := fmt.Sprintf("attachment; filename=\"%s\"", objname)
	reqParams.Set("response-content-disposition", prf)

	// Gernerate presigned get object url.
	presignedURL, err := m.client.PresignedGetObject(context.Background(), bucketName, objname, time.Duration(7*24)*time.Hour, reqParams)
	if err != nil {
		logger.LogErrorWithLine(err, "error crete presigned file")
		return "", err

	}
	return presignedURL.String(), nil
}

func (m MinioServiceImpl) GetUrl(bucketName string, objname string) string {
	return fmt.Sprintf("%s/%s/%s", m.client.EndpointURL().String(), bucketName, objname)
}

func (m MinioServiceImpl) CreateBucket(bucketName string) error {
	opts := minio.MakeBucketOptions{
		Region: "us-east-1",
	}
	err := m.client.MakeBucket(context.Background(), bucketName, opts)
	return err

	//		// Apply custom policy
	//		policy := `{
	//			"Version": "2012-10-17",
	//			"Statement": [
	//					{
	//							"Effect": "Allow",
	//							"Principal": {
	//									"AWS": ["*"]
	//							},
	//							"Action": ["s3:GetObject"],
	//							"Resource": ["arn:aws:s3:::` + bucketName + `/*/public/*"]
	//					}
	//			]
	//	}`
	//
	//	err = m.client.SetBucketPolicy(context.Background(), bucketName, policy)
	//	helper.ErrorPanic(err)
}

func (m MinioServiceImpl) ExistBucket(bucketName string) (bool, error) {
	found, err := m.client.BucketExists(context.Background(), bucketName)
	return found, err
}

func (m MinioServiceImpl) RemoveFile(bucketName string, objName string) bool {
	opts := minio.RemoveObjectOptions{
		GovernanceBypass: true,
	}
	err := m.client.RemoveObject(context.Background(), bucketName, objName, opts)
	if err != nil {
		logger.LogErrorWithLine(err, "error remove file")

		return false
	}

	return true
}
