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
package com.wultra.security.powerauth.controller;

import com.wultra.core.rest.model.base.request.ObjectRequest;
import com.wultra.core.rest.model.base.response.ObjectResponse;
import com.wultra.security.powerauth.model.request.DataExchangeRequest;
import com.wultra.security.powerauth.model.response.DataExchangeResponse;
import com.wultra.security.powerauth.rest.api.spring.annotation.EncryptedRequestBody;
import com.wultra.security.powerauth.rest.api.spring.annotation.PowerAuth;
import com.wultra.security.powerauth.rest.api.spring.annotation.PowerAuthEncryption;
import com.wultra.security.powerauth.rest.api.spring.authentication.PowerAuthApiAuthentication;
import com.wultra.security.powerauth.rest.api.spring.encryption.EncryptionContext;
import com.wultra.security.powerauth.rest.api.spring.encryption.EncryptionScope;
import com.wultra.security.powerauth.rest.api.spring.exception.PowerAuthAuthenticationException;
import com.wultra.security.powerauth.rest.api.spring.exception.PowerAuthEncryptionException;
import com.wultra.security.powerauth.rest.api.spring.exception.authentication.PowerAuthCodeInvalidException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Endpoints receiving and sending encrypted data, used by the encryption tests.
 *
 * @author Lubos Racansky, lubos.racansky@wultra.com
 */
@RestController
@RequestMapping({"exchange/v3", "exchange/v4"})
@Slf4j
public class EncryptedDataExchangeController {

    /**
     * Encrypted data exchange in application scope.
     *
     * @param request Data exchange request.
     * @param encryptionContext Encryption context.
     * @return Data exchange response.
     * @throws PowerAuthEncryptionException In case encryption or decryption fails.
     */
    @PostMapping("application")
    @PowerAuthEncryption(scope = EncryptionScope.APPLICATION_SCOPE)
    public DataExchangeResponse exchangeInApplicationScope(
            @EncryptedRequestBody final DataExchangeRequest request,
            final EncryptionContext encryptionContext) throws PowerAuthEncryptionException {

        checkEncryptionContext(encryptionContext);
        return new DataExchangeResponse("Server successfully decrypted signed data: " + requestData(request) + ", scope: " + encryptionContext.getEncryptionScope());
    }

    /**
     * Encrypted data exchange in activation scope.
     *
     * @param request Data exchange request.
     * @param encryptionContext Encryption context.
     * @return Data exchange response.
     * @throws PowerAuthEncryptionException In case encryption or decryption fails.
     */
    @PostMapping("activation")
    @PowerAuthEncryption(scope = EncryptionScope.ACTIVATION_SCOPE)
    public DataExchangeResponse exchangeInActivationScope(
            @EncryptedRequestBody final DataExchangeRequest request,
            final EncryptionContext encryptionContext) throws PowerAuthEncryptionException {

        checkEncryptionContext(encryptionContext);
        return new DataExchangeResponse("Server successfully decrypted signed data: " + requestData(request) + ", scope: " + encryptionContext.getEncryptionScope());
    }

    /**
     * Signed and encrypted data exchange.
     *
     * @param request Data exchange request.
     * @param encryptionContext Encryption context.
     * @param auth PowerAuth authentication object.
     * @return Data exchange response.
     * @throws PowerAuthAuthenticationException In case signature validation fails.
     * @throws PowerAuthEncryptionException In case encryption or decryption fails.
     */
    @PostMapping("signed")
    @PowerAuth(resourceId = "/exchange/signed")
    @PowerAuthEncryption(scope = EncryptionScope.ACTIVATION_SCOPE)
    public DataExchangeResponse exchangeSignedAndEncryptedData(
            @EncryptedRequestBody final DataExchangeRequest request,
            final EncryptionContext encryptionContext,
            final PowerAuthApiAuthentication auth) throws PowerAuthAuthenticationException, PowerAuthEncryptionException {

        checkAuthentication(auth);
        checkEncryptionContext(encryptionContext);
        return new DataExchangeResponse("Server successfully decrypted data and verified signature, request data: " + requestData(request) + ", user ID: " + auth.getUserId());
    }

    /**
     * Signed and encrypted data exchange of String data.
     *
     * @param requestData Request with String data.
     * @param encryptionContext Encryption context.
     * @param auth PowerAuth authentication object.
     * @return Response data.
     * @throws PowerAuthAuthenticationException In case signature validation fails.
     * @throws PowerAuthEncryptionException In case encryption or decryption fails.
     */
    @PostMapping("signed/string")
    @PowerAuth(resourceId = "/exchange/signed/string")
    @PowerAuthEncryption(scope = EncryptionScope.ACTIVATION_SCOPE)
    public String exchangeSignedAndEncryptedDataString(
            @EncryptedRequestBody final String requestData,
            final EncryptionContext encryptionContext,
            final PowerAuthApiAuthentication auth) throws PowerAuthAuthenticationException, PowerAuthEncryptionException {

        checkAuthentication(auth);
        checkEncryptionContext(encryptionContext);
        return "Server successfully decrypted data and verified signature, request data: " + requestData + ", user ID: " + auth.getUserId();
    }

    /**
     * Encrypted data exchange of raw data.
     *
     * @param requestData Request with raw data.
     * @param encryptionContext Encryption context.
     * @return Request data sent back for verification.
     * @throws PowerAuthEncryptionException In case encryption or decryption fails.
     */
    @PostMapping("raw")
    @PowerAuthEncryption(scope = EncryptionScope.ACTIVATION_SCOPE)
    public byte[] exchangeEncryptedDataRaw(
            @EncryptedRequestBody final byte[] requestData,
            final EncryptionContext encryptionContext) throws PowerAuthEncryptionException {

        checkEncryptionContext(encryptionContext);
        return requestData;
    }

    /**
     * Signed and encrypted data exchange of raw data.
     *
     * @param requestData Request with raw data.
     * @param encryptionContext Encryption context.
     * @param auth PowerAuth authentication object.
     * @return Request data sent back for verification.
     * @throws PowerAuthAuthenticationException In case signature validation fails.
     * @throws PowerAuthEncryptionException In case encryption or decryption fails.
     */
    @PostMapping("signed/raw")
    @PowerAuth(resourceId = "/exchange/signed/raw")
    @PowerAuthEncryption(scope = EncryptionScope.ACTIVATION_SCOPE)
    public byte[] exchangeSignedAndEncryptedDataRaw(
            @EncryptedRequestBody final byte[] requestData,
            final EncryptionContext encryptionContext,
            final PowerAuthApiAuthentication auth) throws PowerAuthAuthenticationException, PowerAuthEncryptionException {

        checkAuthentication(auth);
        checkEncryptionContext(encryptionContext);
        return requestData;
    }

    /**
     * Signed and encrypted data exchange of a generic request.
     *
     * @param request Generic request.
     * @param encryptionContext Encryption context.
     * @param auth PowerAuth authentication object.
     * @return Generic response containing the request data.
     * @throws PowerAuthAuthenticationException In case signature validation fails.
     * @throws PowerAuthEncryptionException In case encryption or decryption fails.
     */
    @PostMapping("signed/generics")
    @PowerAuth(resourceId = "/exchange/signed/generics")
    @PowerAuthEncryption(scope = EncryptionScope.ACTIVATION_SCOPE)
    public ObjectResponse<DataExchangeResponse> exchangeSignedAndEncryptedDataGenerics(
            @EncryptedRequestBody final ObjectRequest<DataExchangeRequest> request,
            final EncryptionContext encryptionContext,
            final PowerAuthApiAuthentication auth) throws PowerAuthAuthenticationException, PowerAuthEncryptionException {

        checkAuthentication(auth);
        checkEncryptionContext(encryptionContext);
        if (request == null || request.getRequestObject() == null) {
            logger.error("Invalid request");
            throw new PowerAuthEncryptionException();
        }

        return new ObjectResponse<>(new DataExchangeResponse(request.getRequestObject().data()));
    }

    private static void checkAuthentication(final PowerAuthApiAuthentication auth) throws PowerAuthCodeInvalidException {
        if (auth == null || auth.getUserId() == null) {
            logger.info("Authentication code validation failed");
            throw new PowerAuthCodeInvalidException();
        }
    }

    private static void checkEncryptionContext(final EncryptionContext encryptionContext) throws PowerAuthEncryptionException {
        if (encryptionContext == null) {
            logger.error("Encryption failed");
            throw new PowerAuthEncryptionException();
        }
    }

    private static String requestData(final DataExchangeRequest request) {
        return request == null ? "''" : request.data();
    }

}
