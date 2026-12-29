package test

import (
	"fmt"
	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/repository"
	db_helper2 "go-va-continous-scanner/services/db_helper"
	"go-va-continous-scanner/services/port_enable"
	"go-va-continous-scanner/services/startup"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestServicePortEnable(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	routes := gin.Default()
	startupService := startup.NewInitServiceImpl(db, routes, pluginhost.NewRegistry())
	startupService.InitDb()
	filter := db_helper2.NewFilterService(db)
	PortEnableRepository := repository.NewPortEnableRepositoryImpl(db, filter)
	servicePortEnable := port_enable.NewPortEnableServiceImpl(PortEnableRepository)
	response, err := servicePortEnable.GetPortEnableByID(1)
	if err != nil || response == nil {
		logger.LogInfo("port-enable con ID 1 non presente, salto il resto del test")
		return
	}
	logger.LogInfo(fmt.Sprintf("%v", response))

	PortEnables, err := servicePortEnable.GetPortEnables(filters.PortEnableFilter{
		Port:      80,
		SortBy:    "ID",
		SortOrder: "desc"})
	if err != nil {
		t.Fail()
	}
	logger.LogInfo(fmt.Sprintf("%v", PortEnables))

	PortEnables, err = servicePortEnable.GetPortEnables(filters.PortEnableFilter{
		Port:      90,
		SortBy:    "ID",
		SortOrder: "desc"})
	if err != nil {
		t.Fail()
	}
	logger.LogInfo(fmt.Sprintf("%v", PortEnables))
	err = servicePortEnable.UpdatePortEnable(response.ID, &dto.PortEnableRequestUpdateDTO{
		HostId: 2,
	})
	if err != nil {
		t.Fail()
	}
	addPortEnable, err := servicePortEnable.AddPortEnable(&dto.PortEnableRequestDTO{
		Port:   90,
		HostId: 1,
	})
	if err != nil {
		t.Fail()
	} else {
		logger.LogInfo(fmt.Sprintf("%v", addPortEnable))
	}

}
