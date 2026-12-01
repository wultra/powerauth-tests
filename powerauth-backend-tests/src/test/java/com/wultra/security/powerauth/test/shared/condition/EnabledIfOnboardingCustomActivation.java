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
package com.wultra.security.powerauth.test.shared.condition;

import org.springframework.test.context.junit.jupiter.EnabledIf;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Enables the annotated test class or method only when {@code powerauth.test.onboarding.custom-activation.enabled}
 * is {@code true}.
 * <p>
 * Use for onboarding tests creating an {@code IDENTITY} activation, which requires a custom activation provider
 * supporting onboarding processes. Vanilla enrollment-server does not provide one, so the property is {@code false}
 * by default.
 *
 * @author Lubos Racansky, lubos.racansky@wultra.com
 */
@Target({ElementType.TYPE, ElementType.METHOD})
@Retention(RetentionPolicy.RUNTIME)
@Documented
@EnabledIf(expression = "${powerauth.test.onboarding.custom-activation.enabled:false}", loadContext = true)
public @interface EnabledIfOnboardingCustomActivation {
}
