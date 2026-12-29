package startup

type InitService interface {
	InitRoute()
	InitDb()   // migrate + seed
	Shutdown() // ferma lo scheduler e rilascia le risorse in background
}
