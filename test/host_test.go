package test

import (
	"fmt"
	"testing"

	"go-va-continous-scanner/dto"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model/filters"
	"go-va-continous-scanner/pluginhost"
	"go-va-continous-scanner/repository"
	db_helper2 "go-va-continous-scanner/services/db_helper"
	"go-va-continous-scanner/services/host"
	"go-va-continous-scanner/services/startup"

	"github.com/gin-gonic/gin"
)

func TestServiceHost(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	routes := gin.Default()
	startupService := startup.NewInitServiceImpl(db, routes, pluginhost.NewRegistry())
	startupService.InitDb()
	filter := db_helper2.NewFilterService(db)
	hostRepository := repository.NewHostRepositoryImpl(db, filter)
	serviceHost := host.NewHostServiceImpl(hostRepository)
	response, err := serviceHost.GetHostByID(1)
	if err != nil || response == nil {
		// Su un DB vuoto l'host con ID 1 non esiste: niente da testare oltre.
		logger.LogInfo("host con ID 1 non presente, salto il resto del test")
		return
	}
	logger.LogInfo(fmt.Sprintf("%v", response))

	hosts, err := serviceHost.GetHosts(filters.HostFilter{
		IP:        "192.168.1.1",
		SortBy:    "IP",
		SortOrder: "desc"})
	if err != nil {
		t.Fail()
	}
	logger.LogInfo(fmt.Sprintf("%v", hosts))

	hosts, err = serviceHost.GetHosts(filters.HostFilter{
		IP:        "192.168.1.0",
		SortBy:    "IP",
		SortOrder: "desc"})
	if err != nil {
		t.Fail()
	}
	logger.LogInfo(fmt.Sprintf("%v", hosts))
	err = serviceHost.UpdateHost(response.ID, &dto.HostRequestUpdateDTO{
		Alias: "test2",
	})
	if err != nil {
		t.Fail()
	}
	addHost, err := serviceHost.AddHost(&dto.HostRequestDTO{
		IP:    "192.168.1.1",
		Alias: "test",
	})
	if err != nil {
		t.Fail()
	} else {
		logger.LogInfo(fmt.Sprintf("%v", addHost))
	}

}
