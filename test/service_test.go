package test

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/repository"
	db_helper2 "go-va-continous-scanner/services/db_helper"
	"go-va-continous-scanner/services/port_service"
	"go-va-continous-scanner/services/startup"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestServiceService(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	routes := gin.Default()
	startupService := startup.NewInitServiceImpl(db, routes, pluginhost.NewRegistry())
	startupService.InitDb()
	filter := db_helper2.NewFilterService(db)
	Repository := repository.NewServiceRepositoryImpl(db, filter)
	service_s := port_service.NewServiceServiceImpl(Repository)
	response, err := service_s.GetServiceByID(1)
	if err != nil || response == nil {
		logger.LogInfo("service con ID 1 non presente, salto il resto del test")
		return
	}
	logger.LogInfo(fmt.Sprintf("%v", response))

	Services, err := service_s.GetServices(filters.ServiceFilter{
		Name:      "apache",
		SortBy:    "IP",
		SortOrder: "desc"})
	if err != nil {
		t.Fail()
	}
	logger.LogInfo(fmt.Sprintf("%v", Services))

	Services, err = service_s.GetServices(filters.ServiceFilter{
		Name:      "192.168.1.0",
		SortBy:    "IP",
		SortOrder: "desc"})
	if err != nil {
		t.Fail()
	}
	logger.LogInfo(fmt.Sprintf("%v", Services))
	err = service_s.UpdateService(response.ID, &dto.ServiceRequestUpdateDTO{
		Name: "test2",
	})
	if err != nil {
		t.Fail()
	}
	addService, err := service_s.AddService(&dto.ServiceRequestDTO{
		Name:  "192.168.1.1",
		Regex: "test",
	})
	if err != nil {
		t.Fail()
	} else {
		logger.LogInfo(fmt.Sprintf("%v", addService))
	}

}
