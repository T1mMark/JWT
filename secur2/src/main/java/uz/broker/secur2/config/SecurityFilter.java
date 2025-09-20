package uz.broker.secur2.config;


import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import uz.broker.secur2.user.Permission;

import java.security.AuthProvider;

@Configuration
@EnableWebSecurity
public class SecurityFilter {

    @Autowired
    private AuthenticationProvider authenticationProvider;

    @Autowired
    private JwtFilter jwtFilter;

    @Bean
    public SecurityFilterChain springSecurityFilterChain(HttpSecurity http) throws Exception {

        http.csrf(csrfConfig -> csrfConfig.disable())
                .sessionManagement(sessionMangConfig -> sessionMangConfig.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authenticationProvider(authenticationProvider)
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests( authConfig ->{
                        authConfig.requestMatchers(HttpMethod.POST, "/auth/register").permitAll();
                        authConfig.requestMatchers("/error").permitAll();

                        authConfig.requestMatchers(HttpMethod.GET, "/product").hasAuthority(Permission.READ_ALL_PRODUCTS.name());
                        authConfig.requestMatchers(HttpMethod.POST, "/product").hasAuthority(Permission.SAVE_ONE_PRODUCT.name());

                        authConfig.anyRequest().denyAll();

                });


        return http.build();
    }
}
