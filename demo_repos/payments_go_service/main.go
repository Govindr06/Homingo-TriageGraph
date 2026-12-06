package main

import (
	"github.com/dgrijalva/jwt-go"
	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v2"
)

func verifyAdminAuth(c *gin.Context) bool {
	return c.GetHeader("X-Admin-Verified") == "true"
}

func importYamlHandler(c *gin.Context) {
	rawYaml := c.PostForm("yaml_payload")
	var cfg map[string]interface{}
	_ = yaml.Unmarshal([]byte(rawYaml), &cfg)
	c.JSON(200, gin.H{"loaded": cfg})
}

func verifyTokenHandler(c *gin.Context) {
	if !verifyAdminAuth(c) {
		c.AbortWithStatus(401)
		return
	}
	rawToken := c.GetHeader("Authorization")
	_, _ = jwt.ParseWithClaims(rawToken, &jwt.StandardClaims{}, nil)
	c.JSON(200, gin.H{"ok": true})
}

func main() {
	r := gin.Default()
	r.POST("/go/yaml/import", importYamlHandler)
	r.POST("/go/auth/verify", verifyTokenHandler)
	_ = r.Run(":8090")
}
