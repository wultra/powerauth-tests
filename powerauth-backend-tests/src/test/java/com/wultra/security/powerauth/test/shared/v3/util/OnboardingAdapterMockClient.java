/*
 * PowerAuth test and related software components
 * Copyright (C) 2026 Wultra s.r.o.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
package com.wultra.security.powerauth.test.shared.v3.util;

import com.wultra.app.enrollmentserver.model.enumeration.OtpType;
import com.wultra.security.powerauth.model.request.OtpDetailRequest;
import com.wultra.security.powerauth.model.response.OtpDetailResponse;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.client.RestClient;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * Client of the WireMock based onboarding adapter mock ({@code enrollment-server-onboarding-adapter-mock}).
 * <p>
 * The mock stores OTP codes delivered by the onboarding server and records all received requests, which allows tests
 * to obtain data that the onboarding server does not expose through its public API.
 *
 * @author Lubos Racansky, lubos.racansky@wultra.com
 */
public final class OnboardingAdapterMockClient {

    private final RestClient restClient;
    private final ObjectMapper objectMapper;

    /**
     * Create a client of the onboarding adapter mock.
     *
     * @param adapterUrl Base URL of the onboarding adapter mock.
     * @param objectMapper Object mapper used to parse recorded request bodies.
     */
    public OnboardingAdapterMockClient(final String adapterUrl, final ObjectMapper objectMapper) {
        this.restClient = RestClient.builder().baseUrl(adapterUrl).build();
        this.objectMapper = objectMapper;
    }

    /**
     * Find the OTP code delivered by the onboarding server for the given process.
     *
     * @param processId Onboarding process identifier.
     * @param otpType OTP type.
     * @return OTP code, or empty if no OTP code of the given type has been delivered for the process.
     */
    public Optional<String> findOtpCode(final String processId, final OtpType otpType) {
        final OtpDetailRequest request = new OtpDetailRequest();
        request.setProcessId(processId);
        request.setOtpType(otpType);

        return restClient.post()
                .uri("/otp/detail")
                .contentType(MediaType.APPLICATION_JSON)
                .body(request)
                .exchange((req, res) -> {
                    if (res.getStatusCode().isSameCodeAs(HttpStatus.BAD_REQUEST)) {
                        return Optional.empty();
                    }
                    assertEquals(HttpStatus.OK, res.getStatusCode(), "Unexpected status of the OTP detail request");
                    return Optional.ofNullable(res.bodyTo(OtpDetailResponse.class))
                            .map(OtpDetailResponse::getOtpCode);
                });
    }

    /**
     * Find the identity verification identifier sent by the onboarding server to the given adapter endpoint for the process.
     *
     * @param path Adapter endpoint path, e.g. {@code /client/evaluate}.
     * @param processId Onboarding process identifier.
     * @return Identity verification identifier from the latest matching request, or empty if no such request has been received.
     */
    public Optional<String> findIdentityVerificationId(final String path, final String processId) {
        final Map<String, Object> criteria = Map.of(
                "method", "POST",
                "url", path,
                "bodyPatterns", List.of(Map.of(
                        "matchesJsonPath", Map.of("expression", "$.processId", "equalTo", processId))));

        final FindRequestsResponse response = restClient.post()
                .uri("/__admin/requests/find")
                .contentType(MediaType.APPLICATION_JSON)
                .body(criteria)
                .retrieve()
                .body(new ParameterizedTypeReference<>() {});

        if (response == null) {
            fail("Unable to read requests recorded by the onboarding adapter mock");
        }

        return response.requests().stream()
                .map(LoggedRequest::body)
                .map(body -> objectMapper.readValue(body, new TypeReference<Map<String, Object>>() {}))
                .map(body -> body.get("identityVerificationId"))
                .filter(Objects::nonNull)
                .map(Object::toString)
                // WireMock returns the recorded requests ordered from the newest one
                .findFirst();
    }

    private record FindRequestsResponse(List<LoggedRequest> requests) {
    }

    private record LoggedRequest(String body) {
    }

}
