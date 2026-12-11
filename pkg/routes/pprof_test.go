package routes

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"

	"github.com/zincsearch/zincsearch/pkg/config"
)

func TestPProfIsOptIn(t *testing.T) {
	was := config.Global.ProfilerEnable
	defer func() { config.Global.ProfilerEnable = was }()

	status := func(enabled bool) int {
		config.Global.ProfilerEnable = enabled
		app := gin.New()
		setDebugRoutes(app)
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil))
		return w.Code
	}

	assert.Equal(t, http.StatusNotFound, status(false))
	assert.Equal(t, http.StatusOK, status(true))
}
