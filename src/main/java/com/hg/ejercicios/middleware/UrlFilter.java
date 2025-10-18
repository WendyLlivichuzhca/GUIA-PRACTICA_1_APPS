package com.hg.ejercicios.middleware;

import jakarta.servlet.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;

public class UrlFilter implements Filter {

    // Lista blanca de IPs permitidas
	private final Set<String> allowedIps = Set.of("127.0.0.1", "::1", "0:0:0:0:0:0:0:1");

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse res = (HttpServletResponse) response;

        String path = req.getRequestURI();
        String clientIp = req.getRemoteAddr();

        System.out.println("🔐 Solicitud: " + path + " | IP: " + clientIp);

        // Solo aplica el filtro a rutas /api/crypto/*
        if (path.startsWith("/api/crypto") && !allowedIps.contains(clientIp)) {
            res.sendError(HttpServletResponse.SC_FORBIDDEN, 
                "⛔ Acceso denegado para IP: " + clientIp);
            return;
        }

        // Si pasa la validación, continúa
        chain.doFilter(request, response);
    }
}
