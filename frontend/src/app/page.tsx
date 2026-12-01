import Link from "next/link";

export default function HomePage() {
  return (
    <div className="mx-auto max-w-2xl py-12">
      <h1 className="text-3xl font-bold text-slate-900">BugForge workbench</h1>
      <p className="mt-3 text-slate-600">Review project analyses, test runs and supporting evidence.</p>
      <div className="mt-6 flex flex-wrap gap-3">
        <Link href="/projects" className="rounded-lg bg-indigo-600 px-4 py-2 font-medium text-white hover:bg-indigo-700">
          Projects
        </Link>
        <Link href="/readiness" className="rounded-lg border border-slate-300 bg-white px-4 py-2 hover:bg-slate-100">
          System readiness
        </Link>
        <Link href="/ai" className="rounded-lg border border-slate-300 bg-white px-4 py-2 hover:bg-slate-100">
          AI provider status
        </Link>
      </div>
    </div>
  );
}
