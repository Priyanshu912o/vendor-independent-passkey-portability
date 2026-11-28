import 'package:app/core/result/result.dart';
import 'package:equatable/equatable.dart';

abstract interface class UseCase<Output, Params> {
  Future<Result<Output>> call(Params params);
}

final class NoParams extends Equatable {
  const NoParams();

  @override
  List<Object?> get props => const [];
}

