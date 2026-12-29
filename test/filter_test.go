package test

import (
	"fmt"
	"go-va-continous-scanner/logger"
	"go-va-continous-scanner/model"
	"go-va-continous-scanner/model/filters"
	db_helper2 "go-va-continous-scanner/services/db_helper"
	"testing"
	"time"
)

func TestCreationFilter(t *testing.T) {
	logger.InitLogger()
	db := apriDB(t)
	filter := db_helper2.NewFilterService(db)
	t3 := filter.GetTypeField(model.Host{}, "id")
	//t4 := filter.GetNameByFilter(filters.HostFilter{}, "id")
	now := time.Now()

	t2 := filter.CreateFilter(filters.HostFilter{
		IP:        "222",
		Alias:     "23232",
		CreatedAt: &now,
		UpdatedAt: &now,
		SortBy:    "IP",
		SortOrder: "desc",
		Page:      1,
		Size:      10,
		Search:    "ss",
	}, model.Host{})

	fmt.Println(t2.Debug().Find(&model.Host{}))
	fmt.Println(t3)
}
