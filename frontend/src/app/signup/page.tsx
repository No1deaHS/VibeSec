"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { type FormEvent, useState } from "react";
import { Button, Card, ErrorBox, Field, inputClass } from "@/components/ui";
import { ApiError, apiFetch } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import type { TokenResponse } from "@/lib/types";

export default function SignupPage() {
  const router = useRouter();
  const { signIn } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const password = String(form.get("password"));
    if (password !== String(form.get("passwordConfirm"))) {
      setError("비밀번호 확인이 일치하지 않습니다");
      return;
    }
    setPending(true);
    setError(null);
    try {
      const { data } = await apiFetch<TokenResponse>("/auth/signup", {
        method: "POST",
        body: { email: String(form.get("email")), password },
      });
      signIn(data.accessToken);
      router.replace("/scans/new");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "가입에 실패했습니다");
    } finally {
      setPending(false);
    }
  }

  return (
    <Card className="mx-auto mt-10 max-w-sm p-6">
      <h1 className="text-xl font-semibold">회원가입</h1>
      <form onSubmit={onSubmit} className="mt-5 space-y-4">
        <Field label="이메일">
          <input
            name="email"
            type="email"
            required
            maxLength={255}
            autoComplete="email"
            className={inputClass}
          />
        </Field>
        <Field label="비밀번호" hint="8자 이상">
          <input
            name="password"
            type="password"
            required
            minLength={8}
            maxLength={128}
            autoComplete="new-password"
            className={inputClass}
          />
        </Field>
        <Field label="비밀번호 확인">
          <input
            name="passwordConfirm"
            type="password"
            required
            minLength={8}
            autoComplete="new-password"
            className={inputClass}
          />
        </Field>
        <ErrorBox message={error} />
        <Button type="submit" disabled={pending} className="w-full">
          {pending ? "가입 중…" : "가입하기"}
        </Button>
      </form>
      <p className="mt-4 text-center text-sm text-ink-2">
        이미 계정이 있나요?{" "}
        <Link href="/login" className="font-medium text-accent">
          로그인
        </Link>
      </p>
    </Card>
  );
}
