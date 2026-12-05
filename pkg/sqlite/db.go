/*
 * @Author: LinkLeong link@icewhale.com
 * @Date: 2022-05-13 18:15:46
 * @LastEditors: LinkLeong
 * @LastEditTime: 2022-07-11 18:10:53
 * @Description:
 * @Website: https://www.casaos.io
 * Copyright (c) 2022 by icewhale, All Rights Reserved.
 */
package sqlite

import (
	"time"

	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/CasaOS-UserService/model"
	"github.com/ReCasaOS/CasaOS-UserService/pkg/utils/file"
	model2 "github.com/ReCasaOS/CasaOS-UserService/service/model"
	"github.com/glebarez/sqlite"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

var gdb *gorm.DB

func GetDb(dbPath string) *gorm.DB {
	if gdb != nil {
		return gdb
	}

	file.IsNotExistMkDir(dbPath)
	// busy_timeout: a second process on the same file (`-ru`, `-bootstrap-admin` beside the running
	// service) waits for the other's write instead of failing at once with SQLITE_BUSY
	db, err := gorm.Open(sqlite.Open(dbPath+"/user.db?_pragma=busy_timeout(5000)"), &gorm.Config{})
	if err != nil {
		panic(err)
	}

	c, _ := db.DB()
	c.SetMaxIdleConns(10)
	c.SetMaxOpenConns(1)
	c.SetConnMaxIdleTime(time.Second * 1000)

	gdb = db

	err = migrateAll(db)
	if err != nil {
		logger.Error("check or create db error", zap.Any("error", err))
	}
	return db
}

func migrateAll(db *gorm.DB) error {
	return db.AutoMigrate(model2.UserDBModel{}, model.EventModel{}, model2.PasskeyDBModel{})
}
