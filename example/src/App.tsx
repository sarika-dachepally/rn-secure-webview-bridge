/**
 * Demo: a tiny "bank" app showing how to use SecureBridge.
 *
 * The WebView loads a mock statements page (statements.html). The page calls
 * back into the app via SecureBridge for things only the native app should do:
 * fetching the encrypted PDF, requesting an OTP, and authorising a transfer.
 *
 * Run with:
 *   cd example && yarn && yarn ios   (or yarn android)
 */

import React, { useCallback, useMemo, useRef } from 'react';
import { SafeAreaView, StatusBar, StyleSheet, Text, View } from 'react-native';
import { WebView, type WebViewMessageEvent } from 'react-native-webview';
import { SecureBridge } from 'rn-secure-webview-bridge';
import { registerBankHandlers } from './handlers';

// In production, this comes from a server-issued session token bound to the
// user's authenticated session. NEVER hardcode in shipped binaries.
const DEMO_SECRET = 'demo-secret-replace-in-production';
const ALLOWED_ORIGINS = ['https://statements.bank.example.com'] as const;

export default function App() {
  const webViewRef = useRef<WebView>(null);

  const bridge = useMemo(() => {
    const b = new SecureBridge({
      allowedOrigins: ALLOWED_ORIGINS,
      sharedSecret: DEMO_SECRET,
      // Demo logger — in production wire this to Dynatrace, Sentry, etc.
      logger: {
        info: (event, meta) => console.log('[bridge:info]', event, meta),
        warn: (event, meta) => console.warn('[bridge:warn]', event, meta),
        error: (event, meta) => console.error('[bridge:error]', event, meta),
      },
    });
    registerBankHandlers(b);
    return b;
  }, []);

  const onMessage = useCallback(
    async (event: WebViewMessageEvent) => {
      const result = await bridge.handleMessage(event.nativeEvent.data);
      // Post the reply back into the WebView via injectJavaScript.
      // We do NOT use eval — we call a known function the page defines.
      const escaped = JSON.stringify(result.reply);
      webViewRef.current?.injectJavaScript(
        `window.__bridge && window.__bridge.handleReply(${escaped}); true;`,
      );
    },
    [bridge],
  );

  return (
    <SafeAreaView style={styles.root}>
      <StatusBar barStyle="dark-content" />
      <View style={styles.header}>
        <Text style={styles.title}>Demo Bank</Text>
        <Text style={styles.subtitle}>Statements (loaded in WebView)</Text>
      </View>
      <WebView
        ref={webViewRef}
        source={{ uri: 'https://statements.bank.example.com/index.html' }}
        onMessage={onMessage}
        originWhitelist={ALLOWED_ORIGINS.slice()}
        // Defense in depth: don't allow file://, no mixed content, etc.
        javaScriptEnabled
        domStorageEnabled
        mixedContentMode="never"
        allowFileAccess={false}
        allowUniversalAccessFromFileURLs={false}
        style={styles.webview}
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#FFFFFF' },
  header: { paddingHorizontal: 16, paddingVertical: 12, borderBottomWidth: 1, borderBottomColor: '#E5E7EB' },
  title: { fontSize: 20, fontWeight: '700', color: '#111827' },
  subtitle: { fontSize: 13, color: '#6B7280', marginTop: 2 },
  webview: { flex: 1 },
});
