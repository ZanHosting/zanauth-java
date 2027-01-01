package com.zanauth;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** What a sign-in requests. Each setter mutates this object and returns it. */
public final class SignInOptions {
    List<String> scopes = List.of("openid", "profile", "email");
    final Map<String, String> extraParameters = new LinkedHashMap<>();
    String prompt;
    String loginHint;
    String uiLocales;
    String resource;
    String inviteKey;

    SignInOptions copy() {
        SignInOptions copy = new SignInOptions();
        copy.scopes = scopes;
        copy.extraParameters.putAll(extraParameters);
        copy.prompt = prompt;
        copy.loginHint = loginHint;
        copy.uiLocales = uiLocales;
        copy.resource = resource;
        copy.inviteKey = inviteKey;
        return copy;
    }

    public SignInOptions scopes(String... names) {
        scopes = List.of(names);
        return this;
    }

    public SignInOptions prompt(String value) {
        prompt = value;
        return this;
    }

    public SignInOptions loginHint(String value) {
        loginHint = value;
        return this;
    }

    public SignInOptions uiLocales(String value) {
        uiLocales = value;
        return this;
    }

    public SignInOptions resource(String value) {
        resource = value;
        return this;
    }

    /** The invite's key, from the {@code za_invite_key} in the address of the app's start page. */
    public SignInOptions inviteKey(String value) {
        inviteKey = value;
        return this;
    }

    /** Adds an extra authorization parameter. A name the SDK sets itself is refused at {@code start}. */
    public SignInOptions extraParameter(String name, String value) {
        extraParameters.put(name, value);
        return this;
    }
}
