using BenchmarkDotNet.Running;
using Benchmarks;

// 인자 없이 실행하면 기존대로 주 벤치마크를 바로 돌린다(BenchmarkSwitcher는 대화형 메뉴를 띄운다).
// 부가 벤치마크는 --filter로 고른다. 예: dotnet run -c Release -- --filter *ShuffleIntrinsic*
if (args.Length == 0)
{
	BenchmarkRunner.Run<AuditableRandomBenchmarks>();
	return;
}

BenchmarkSwitcher
	.FromTypes([typeof(AuditableRandomBenchmarks), typeof(ShuffleIntrinsicBenchmarks), typeof(TickContentionBenchmarks)])
	.Run(args);
