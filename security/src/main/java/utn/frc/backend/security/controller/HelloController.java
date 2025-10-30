package utn.frc.backend.security.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HelloController {

    @Operation(summary = "Público (sin token)")
    @GetMapping("/publico")
    public ResponseEntity<String> publico() {
        return ResponseEntity.ok("Hola mundo (público) 👋");
    }

    @Operation(summary = "Protegido USUARIO/ADMIN",
            security = @SecurityRequirement(name = "bearer-key"))
    @GetMapping("/protegido-usuarios")
    public ResponseEntity<String> protegidoUsuarios(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok("Recurso de USUARIO/ADMIN. Sub=" + jwt.getSubject());
    }

    @Operation(summary = "Solo ADMIN",
            security = @SecurityRequirement(name = "bearer-key"))
    @GetMapping("/protegido-administradores")
    public ResponseEntity<String> protegidoAdmins(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok("Recurso de ADMIN. Sub=" + jwt.getSubject());
    }
}
