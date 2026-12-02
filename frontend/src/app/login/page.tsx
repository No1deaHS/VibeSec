"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { type FormEvent, Suspense, useState } from "react";
import { Button, Card, ErrorBox, Field, inputClass } from "@/components/ui";
import { ApiError, apiFetch } from "@/lib/api";
import { safeNextPath, useAuth } from "@/lib/auth";
import type { TokenResponse } from "@/lib/types";

function LoginForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const { signIn } = useAuth();
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setPending(true);
    setError(null);
    try {
      const { data } = await apiFetch<TokenResponse>("/auth/login", {
        method: "POST",
        body: {
          email: String(form.get("email")),
          password: String(form.get("password")),
        },
      });
      signIn(data.accessToken);
      router.replace(safeNextPath(searchParams.get("next")));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "로그인에 실패했습니다");
    } finally {
      setPending(false);
    }
  }

  return (
    <Card className="mx-auto mt-10 max-w-sm p-6">
      <h1 className="text-xl font-semibold">로그인</h1>
      <form onSubmit={onSubmit} className="mt-5 space-y-4">
        <Field label="이메일" hint="아이디는 가입할 때 쓴 이메일입니다">
          <input
            name="email"
            type="email"
            required
            autoComplete="email"
            className={inputClass}
          />
        </Field>
        <Field label="비밀번호">
          <input
            name="password"
            type="password"
            required
            minLength={8}
            autoComplete="current-password"
            className={inputClass}
          />
        </Field>
        <ErrorBox message={error} />
        <Button type="submit" disabled={pending} className="w-full">
          {pending ? "로그인 중…" : "로그인"}
        </Button>
      </form>
      <p className="mt-3 text-center text-xs text-muted">
        비밀번호를 잊으셨나요? 관리자에게 문의해 주세요
      </p>
      <p className="mt-4 text-center text-sm text-ink-2">
        계정이 없나요?{" "}
        <Link href="/signup" className="font-medium text-accent">
          회원가입
        </Link>
      </p>
      <p className="mt-2 text-center text-sm text-ink-2">
        처음 써 보시나요?{" "}
        <Link href="/tryout" className="font-medium text-accent">
          체험 안내
        </Link>
      </p>
    </Card>
  );
}

export default function LoginPage() {
  return (
    <Suspense>
      <LoginForm />
    </Suspense>
  );
}
