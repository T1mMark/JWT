package uz.broker.secur2.config;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.stereotype.Service;
import uz.broker.secur2.user.User;

import java.security.Key;
import java.util.Date;
import java.util.Map;

@Service
public class JwtService {


    public String generateToken(User user, Map<String, Object> claims) {


        Jwts.builder()
                .setClaims(claims)
                .setSubject(user.getUsername())
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + 1000 * 60 * 60 * 24))
                .signWith(generateKey(), SignatureAlgorithm.HS256)
                .compact();

        return null;

    }

    private Key generateKey() {
        byte[] secretKey = Decoders.BASE64.decode("aGkgYnJvIGhvdyBhcmUgdSBnbyB0byBib3cK");
        return Keys.hmacShaKeyFor(secretKey);
    }


    public String extractUsername(String token) {
        return extractAllClaims(token).getSubject();
    }

    public Claims extractAllClaims(String jwtToken) {
        return Jwts.parserBuilder()
                .setSigningKey(generateKey()).build()
                .parseClaimsJws(jwtToken).getBody();
    }
}
